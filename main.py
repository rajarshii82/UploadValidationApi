import json
import logging
import os
from datetime import datetime
from functools import lru_cache
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import urlopen
from uuid import UUID

import boto3
from botocore.config import Config
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwk, jwt
from jose.utils import base64url_decode
from mangum import Mangum
import psycopg
from psycopg import Error as PsycopgError
from psycopg.errors import ForeignKeyViolation
from pydantic import BaseModel, Field


LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(level=LOG_LEVEL)
logger = logging.getLogger(__name__)
logger.setLevel(LOG_LEVEL)

AWS_REGION = os.environ.get("AWS_REGION", "us-east-2")
S3_BUCKET = os.environ.get("S3_BUCKET", "legaldoc-upload-dev-east2")

AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID")
AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY")
AWS_SESSION_TOKEN = os.environ.get("AWS_SESSION_TOKEN")

COGNITO_REGION = os.environ["COGNITO_REGION"]
COGNITO_USER_POOL_ID = os.environ["COGNITO_USER_POOL_ID"]
COGNITO_APP_CLIENT_ID = os.environ["COGNITO_APP_CLIENT_ID"]

PRESIGNED_URL_EXPIRES_SECONDS = 900

DATABASE_URL = os.environ["POSTGRES_URL"]

COGNITO_ISSUER = (
    f"https://cognito-idp.{COGNITO_REGION}.amazonaws.com/{COGNITO_USER_POOL_ID}"
)
COGNITO_JWKS_URL = f"{COGNITO_ISSUER}/.well-known/jwks.json"
FRONTEND_ORIGINS = [
    "http://localhost:3000",
    "https://feature-amplify-ready.d19c918citw9a2.amplifyapp.com",
]


def summarize_jwks(jwks: dict[str, Any] | None) -> dict[str, Any]:
    keys = jwks.get("keys", []) if jwks else []
    return {
        "keys_count": len(keys),
        "kids": [key.get("kid") for key in keys],
        "key_types": [key.get("kty") for key in keys],
        "key_uses": [key.get("use") for key in keys],
        "algorithms": [key.get("alg") for key in keys],
    }


def summarize_jwt_headers(token_headers: dict[str, Any] | None) -> dict[str, Any]:
    if not token_headers:
        return {}
    return {
        "kid": token_headers.get("kid"),
        "alg": token_headers.get("alg"),
        "typ": token_headers.get("typ"),
    }


app = FastAPI(title="LegalDoc Upload Validation API")
login_app = app
security = HTTPBearer(auto_error=False)

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)


class PresignedUrlRequest(BaseModel):
    projectName: str = Field(..., min_length=1, max_length=128)
    fileName: str = Field(..., min_length=1, max_length=255)
    contentType: str = Field(default="application/octet-stream", min_length=1)


class PresignedUrlResponse(BaseModel):
    status: str
    documentId: UUID
    documentStatus: str
    createdAt: datetime
    uploadUrl: str
    bucket: str
    key: str
    prefix: str
    expiresIn: int
    cognitoSub: str


@lru_cache(maxsize=1)
def get_cognito_jwks() -> dict[str, Any]:
    try:
        with urlopen(COGNITO_JWKS_URL, timeout=10) as response:
            jwks = json.loads(response.read().decode("utf-8"))
            logger.info(
                "Fetched Cognito JWKS | jwks=%s",
                json.dumps(summarize_jwks(jwks), default=str),
            )
            return jwks
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
        logger.warning("Unable to fetch Cognito signing keys", exc_info=exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unable to fetch Cognito signing keys. Check Cognito user pool config.",
        ) from exc


def find_signing_key(key_id: str | None) -> dict[str, Any] | None:
    for key in get_cognito_jwks().get("keys", []):
        if key.get("kid") == key_id:
            return key
    return None


def get_signing_key(token: str) -> dict[str, Any]:
    try:
        token_headers = jwt.get_unverified_header(token)
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid JWT header",
        ) from exc

    jwks = get_cognito_jwks()
    key_id = token_headers.get("kid")
    logger.info(
        "Looking up Cognito JWT signing key | jwt_headers=%s | jwks=%s",
        json.dumps(summarize_jwt_headers(token_headers), default=str),
        json.dumps(summarize_jwks(jwks), default=str),
    )
    signing_key = find_signing_key(key_id)
    if signing_key is not None:
        return signing_key

    get_cognito_jwks.cache_clear()
    logger.info(
        "Cognito JWT signing key not found in cached JWKS; refreshed cache | kid=%s",
        key_id,
    )
    signing_key = find_signing_key(key_id)
    if signing_key is not None:
        return signing_key

    logger.warning(
        "JWT signing key not found after JWKS refresh | jwt_headers=%s | jwks=%s | cognito_jwks_url=%s",
        json.dumps(summarize_jwt_headers(token_headers), default=str),
        json.dumps(summarize_jwks(get_cognito_jwks()), default=str),
        COGNITO_JWKS_URL,
    )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="JWT signing key not found",
    )


def verify_jwt_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict[str, Any]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must be: Bearer <jwt>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    signing_key = get_signing_key(token)

    try:
        message, encoded_signature = token.rsplit(".", 1)
        decoded_signature = base64url_decode(encoded_signature.encode("utf-8"))
        public_key = jwk.construct(signing_key)
        if not public_key.verify(message.encode("utf-8"), decoded_signature):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid JWT signature",
            )

        claims = jwt.get_unverified_claims(token)
        issuer = claims.get("iss")
        if issuer != COGNITO_ISSUER:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid JWT issuer",
            )

        jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            issuer=COGNITO_ISSUER,
            options={"verify_aud": False},
        )
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired JWT token",
        ) from exc

    token_use = claims.get("token_use")
    client_claim = "aud" if token_use == "id" else "client_id"
    if claims.get(client_claim) != COGNITO_APP_CLIENT_ID:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Cognito app client",
        )

    if not claims.get("sub"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT token does not contain Cognito sub",
        )

    return claims


def clean_s3_path_part(value: str) -> str:
    cleaned = value.strip().replace("\\", "/").strip("/")
    if not cleaned or ".." in cleaned or cleaned.startswith("."):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid S3 path value",
        )
    return cleaned


@lru_cache(maxsize=1)
def get_s3_client():
    client_kwargs: dict[str, Any] = {
        "region_name": AWS_REGION,
        "endpoint_url": f"https://s3.{AWS_REGION}.amazonaws.com",
        "config": Config(signature_version="s3v4"),
    }
    if AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY:
        client_kwargs["aws_access_key_id"] = AWS_ACCESS_KEY_ID
        client_kwargs["aws_secret_access_key"] = AWS_SECRET_ACCESS_KEY
        if AWS_SESSION_TOKEN:
            client_kwargs["aws_session_token"] = AWS_SESSION_TOKEN

    return boto3.client("s3", **client_kwargs)


def save_document(
    cognito_sub: str,
    project_name: str,
    file_name: str,
    file_type: str,
    s3_key: str,
) -> tuple[UUID, str, datetime]:
    try:
        with psycopg.connect(DATABASE_URL) as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id
                    FROM public.projects
                    WHERE user_id = %s
                      AND name = %s
                    LIMIT 1
                    """,
                    (cognito_sub, project_name),
                )
                project = cursor.fetchone()
                if project is None:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail="Project not found",
                    )
                project_id = project[0]

                cursor.execute(
                    """
                    INSERT INTO public.documents (
                        project_id,
                        file_name,
                        file_type,
                        s3_key
                    )
                    VALUES (%s, %s, %s, %s)
                    RETURNING id, status, created_at
                    """,
                    (project_id, file_name, file_type, s3_key),
                )
                document = cursor.fetchone()
    except ForeignKeyViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found",
        ) from exc
    except PsycopgError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to save document details",
        ) from exc

    if document is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Document details were not saved",
        )

    return document


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/presigned-url", response_model=PresignedUrlResponse)
def create_presigned_url(
    request: PresignedUrlRequest,
    claims: dict[str, Any] = Depends(verify_jwt_token),
) -> PresignedUrlResponse:
    cognito_sub = clean_s3_path_part(claims["sub"])
    project_name = clean_s3_path_part(request.projectName)
    file_name = clean_s3_path_part(request.fileName)

    prefix = f"{cognito_sub}/{project_name}/"
    key = f"{prefix}{file_name}"
    document_id, document_status, created_at = save_document(
        cognito_sub=cognito_sub,
        project_name=project_name,
        file_name=file_name,
        file_type=request.contentType,
        s3_key=key,
    )

    upload_url = get_s3_client().generate_presigned_url(
        ClientMethod="put_object",
        Params={
            "Bucket": S3_BUCKET,
            "Key": key,
            "ContentType": request.contentType,
        },
        ExpiresIn=PRESIGNED_URL_EXPIRES_SECONDS,
    )

    return PresignedUrlResponse(
        status="ok",
        documentId=document_id,
        documentStatus=document_status,
        createdAt=created_at,
        uploadUrl=upload_url,
        bucket=S3_BUCKET,
        key=key,
        prefix=prefix,
        expiresIn=PRESIGNED_URL_EXPIRES_SECONDS,
        cognitoSub=cognito_sub,
    )


handler = Mangum(app)
