# Authentication Backend — Email OTP Password Reset

Java 21 · Spring Boot 3.5.6 · Spring Security · JWT · MySQL · Gmail SMTP

## Included
- Registration and login with BCrypt password hashing
- JWT protected `GET /api/auth/me`
- Forgot-password email OTP (6 digits, 5-minute expiry)
- Server-generated CAPTCHA image (one-time, 5-minute expiry)
- OTP attempt limit (5) and resend cooldown (60 seconds)
- Single-use reset token (10-minute expiry)
- New password stored using BCrypt
- Generic forgot-password response to reduce account enumeration

## Requirements
- JDK 21
- Maven 3.6+
- MySQL 8+
- Gmail account with 2-Step Verification and an App Password

## Database
```sql
CREATE DATABASE authentication_db;
```
Set `DB_USERNAME` and `DB_PASSWORD` environment variables, or edit local properties.

## Gmail SMTP setup
1. Enable Google 2-Step Verification.
2. Create an App Password at https://myaccount.google.com/apppasswords.
3. Set environment variables in the terminal before running:
   - `MAIL_USERNAME` = your Gmail address
   - `MAIL_APP_PASSWORD` = the 16-character Google App Password (spaces may be omitted)
4. Do not put the App Password in Git or share it in chat.

Windows PowerShell example (current terminal only):
```powershell
$env:MAIL_USERNAME="youraddress@gmail.com"
$env:MAIL_APP_PASSWORD="your16charapppassword"
mvn spring-boot:run
```

Also set a strong private `JWT_SECRET` (Base64-encoded key of at least 32 bytes) for any deployment. The bundled JWT secret is for local development only.

## Run
```bash
mvn spring-boot:run
```
Server: `http://localhost:8080`

## Postman workflow

### A. Get CAPTCHA
`GET http://localhost:8080/api/auth/captcha`

Response contains `captchaId` and `imageBase64`. Display/decode the Base64 PNG to read the challenge; do not expect the answer in the JSON.

### B. Request OTP
`POST http://localhost:8080/api/auth/forgot-password`
```json
{"email":"your-registered-email@gmail.com"}
```
A generic response is returned whether or not the email is registered. For an existing email, the OTP is sent by Gmail SMTP. Resend cooldown is 60 seconds.

### C. Verify OTP and CAPTCHA
`POST http://localhost:8080/api/auth/verify-otp`
```json
{
  "email":"your-registered-email@gmail.com",
  "otp":"123456",
  "captchaId":"COPY_FROM_CAPTCHA_RESPONSE",
  "captchaText":"TYPE_TEXT_SHOWN_IN_CAPTCHA_IMAGE"
}
```
Response returns `resetToken`. Save it securely for the next request. CAPTCHA is one-use and expires after 5 minutes.

### D. Reset password
`POST http://localhost:8080/api/auth/reset-password`
```json
{
  "resetToken":"COPY_FROM_VERIFY_RESPONSE",
  "newPassword":"NewStrong@123",
  "confirmPassword":"NewStrong@123"
}
```
Then log in with the new password at `POST /api/auth/login`.

## Important implementation notes
- OTP is stored as a BCrypt hash, not plain text.
- Reset token is stored as a SHA-256 hash and can be used once.
- CAPTCHA challenges are held in application memory; in a multi-instance deployment use a shared store such as Redis.
- Add production rate limiting, monitoring, HTTPS, secure token storage and database migrations before deployment.
- The service deliberately does not reveal whether an email address exists.
