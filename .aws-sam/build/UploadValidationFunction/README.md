# Upload Validation API

FastAPI service that verifies a Cognito JWT, extracts `sub`, and returns an S3
presigned upload URL for:

```text
legaldoc-upload-dev-east2/{cognito[sub]}/{projectName}/{fileName}
```

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --reload
```

## Environment Variables

Set these environment variables before starting the API:

- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `COGNITO_REGION`
- `COGNITO_USER_POOL_ID`
- `COGNITO_APP_CLIENT_ID`
- `POSTGRES_URL`
- `S3_BUCKET`

Example:

```powershell
$env:AWS_ACCESS_KEY_ID = "<access-key-id>"
$env:AWS_SECRET_ACCESS_KEY = "<secret-access-key>"
$env:COGNITO_REGION = "us-east-1"
$env:COGNITO_USER_POOL_ID = "<user-pool-id>"
$env:COGNITO_APP_CLIENT_ID = "<app-client-id>"
$env:POSTGRES_URL = "postgresql://<user>:<password>@<host>:5432/<database>"
$env:S3_BUCKET = "legaldoc-upload-dev-east2"
uvicorn main:app --reload
```

For local development you may set `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY`. In Lambda, the API uses the function execution role.

## AWS SAM

This project includes a SAM template with an HTTP API Gateway and a Mangum
Lambda handler:

```powershell
sam build --use-container
sam deploy --guided
```

The deploy prompts map to these template parameters:

- `PostgresUrl`
- `CognitoRegion`
- `CognitoUserPoolId`
- `CognitoAppClientId`
- `S3Bucket`

The Lambda handler is `main.handler`. The FastAPI app remains available for
local development as `main:app`.

## Request

```http
POST /presigned-url
Authorization: Bearer <cognito-jwt>
Content-Type: application/json

{
  "projectName": "my-project",
  "fileName": "document.pdf",
  "contentType": "application/pdf"
}
```

The frontend must send the Cognito token in the `Authorization` header.

The API uses the token's Cognito `sub` and `projectName` to find
`public.projects.id`, then inserts that `project_id` into `public.documents`.

```javascript
await fetch("http://127.0.0.1:8000/presigned-url", {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${jwt}`,
    "Content-Type": "application/json"
  },
  body: JSON.stringify({
    projectName: "my-project",
    fileName: "document.pdf",
    contentType: "application/pdf"
  })
});
```

Use the returned `uploadUrl` with an HTTP `PUT` request. The `Content-Type`
header on the `PUT` must match the `contentType` value used to create the URL.

Successful response returns HTTP `200 OK`:

```json
{
  "status": "ok",
  "documentId": "00000000-0000-0000-0000-000000000000",
  "documentStatus": "UPLOADED",
  "createdAt": "2026-07-08T12:00:00Z",
  "uploadUrl": "https://...",
  "bucket": "legaldoc-upload-dev-east2",
  "key": "{cognitoSub}/my-project/document.pdf",
  "prefix": "{cognitoSub}/my-project/",
  "expiresIn": 900,
  "cognitoSub": "{cognitoSub}"
}
```
