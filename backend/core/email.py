import os
import ssl
import smtplib
from email.message import EmailMessage
import logging

logger = logging.getLogger(__name__)

# Basic configuration — all values should be set via environment variables
SMTP_SERVER = os.getenv("SMTP_SERVER", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
FROM_EMAIL = os.getenv("FROM_EMAIL", "")
REPLY_TO_EMAIL = os.getenv("REPLY_TO_EMAIL", "")
BASE_URL = os.getenv("VULNERAX_BASE_URL", "http://127.0.0.1:5175")

async def send_reset_password_email(to_email: str, token: str):
    """
    Send a password reset email. If SMTP is not configured, logs the token to the console.
    """
    reset_link = f"{BASE_URL}/reset-password?token={token}"
    
    msg_body = f"""
Hello,

You have requested to reset your password for VulneraX.
Please click on the following link to set a new password:

{reset_link}

If you did not request a password reset, please ignore this email.

Best,
VulneraX Team
    """

    if not SMTP_SERVER or not FROM_EMAIL:
        # Fallback for local development and desktop application without SMTP
        logger.info("\n" + "="*50)
        logger.info("  PASSWORD RESET REQUESTED")
        logger.info(f"  User Email: {to_email}")
        logger.info(f"  Reset Link: {reset_link}")
        logger.info("="*50 + "\n")
        print("\n" + "="*50)
        print("  PASSWORD RESET REQUESTED")
        print(f"  User Email: {to_email}")
        print(f"  Reset Link: {reset_link}")
        print("="*50 + "\n")
        return True

    try:
        msg = EmailMessage()
        msg.set_content(msg_body)
        msg["Subject"] = "VulneraX Password Reset"
        msg["From"] = FROM_EMAIL
        msg["To"] = to_email
        if REPLY_TO_EMAIL:
            msg["Reply-To"] = REPLY_TO_EMAIL

        # Send via standard smtplib with explicit SSL context
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            if SMTP_PORT == 587:
                # Use a proper SSL context instead of the bare default
                tls_context = ssl.create_default_context()
                server.starttls(context=tls_context)
            if SMTP_USERNAME and SMTP_PASSWORD:
                server.login(SMTP_USERNAME, SMTP_PASSWORD)
            server.send_message(msg)
        return True
    except Exception as e:
        logger.error(f"Failed to send email to {to_email}: {e}")
        print(f"Fallback Reset Link: {reset_link}")
        return False
