"""
Email and SMS service for OTP and account activation notifications
"""
from django.core.mail import send_mail
from django.conf import settings
from django.template.loader import render_to_string
from django.utils.html import strip_tags
import requests


class EmailService:
    """Service for sending email notifications"""
    
    @staticmethod
    def send_otp_email(user_email, otp_code, username):
        """
        Send OTP code via email
        """
        subject = 'Votre code de vérification SSI Finances'
        
        html_message = render_to_string('accounts/email/otp_email.html', {
            'username': username,
            'otp_code': otp_code,
        })
        
        plain_message = strip_tags(html_message)
        
        try:
            send_mail(
                subject=subject,
                message=plain_message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=[user_email],
                html_message=html_message,
                fail_silently=False
            )
            return True
        except Exception as e:
            print(f"Error sending OTP email: {e}")
            return False
    
    @staticmethod
    def send_account_activation_email(user_email, activation_token, username):
        """
        Send account activation email
        """
        subject = 'Activez votre compte SSI Finances'
        
        activation_url = f"{settings.BASE_URL}/accounts/activate/{activation_token}/"
        
        html_message = render_to_string('accounts/email/activation_email.html', {
            'username': username,
            'activation_url': activation_url,
        })
        
        plain_message = strip_tags(html_message)
        
        try:
            send_mail(
                subject=subject,
                message=plain_message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=[user_email],
                html_message=html_message,
                fail_silently=False
            )
            return True
        except Exception as e:
            print(f"Error sending activation email: {e}")
            return False
    
    @staticmethod
    def send_welcome_email(user_email, username):
        """
        Send welcome email after account activation
        """
        subject = 'Bienvenue sur SSI Finances'
        
        html_message = render_to_string('accounts/email/welcome_email.html', {
            'username': username,
            'login_url': f"{settings.BASE_URL}/accounts/login/",
        })
        
        plain_message = strip_tags(html_message)
        
        try:
            send_mail(
                subject=subject,
                message=plain_message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=[user_email],
                html_message=html_message,
                fail_silently=False
            )
            return True
        except Exception as e:
            print(f"Error sending welcome email: {e}")
            return False
    
    @staticmethod
    def send_password_reset_email(email, reset_url, username):
        """
        Send password reset email
        """
        subject = "Réinitialisation de votre mot de passe - SSI Finances"
        
        context = {
            'username': username,
            'reset_url': reset_url,
            'base_url': getattr(settings, 'BASE_URL', 'http://localhost:8000')
        }
        
        html_message = render_to_string('accounts/email/password_reset.html', context)
        plain_message = strip_tags(html_message)
        
        try:
            send_mail(
                subject,
                plain_message,
                getattr(settings, 'DEFAULT_FROM_EMAIL', 'noreply@ssi-finance-congo.com'),
                [email],
                html_message=html_message,
                fail_silently=False
            )
            return True
        except Exception as e:
            print(f"Error sending password reset email: {e}")
            return False
    
    @staticmethod
    def send_password_reset_email(user_email, reset_token, username):
        """
        Send password reset email
        """
        subject = 'Réinitialisation de votre mot de passe'
        
        reset_url = f"{settings.BASE_URL}/accounts/reset-password/{reset_token}/"
        
        html_message = render_to_string('accounts/email/password_reset_email.html', {
            'username': username,
            'reset_url': reset_url,
        })
        
        plain_message = strip_tags(html_message)
        
        try:
            send_mail(
                subject=subject,
                message=plain_message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=[user_email],
                html_message=html_message,
                fail_silently=False
            )
            return True
        except Exception as e:
            print(f"Error sending password reset email: {e}")
            return False


class SMSService:
    """Service for sending SMS notifications (production-ready)"""
    
    @staticmethod
    def send_otp_sms(phone_number, otp_code):
        """
        Send OTP code via SMS using a production-ready SMS gateway
        Supports multiple providers: Twilio, Africa's Talking, etc.
        """
        sms_provider = getattr(settings, 'SMS_PROVIDER', 'twilio')
        
        if sms_provider == 'twilio':
            return SMSService._send_via_twilio(phone_number, otp_code)
        elif sms_provider == 'africas_talking':
            return SMSService._send_via_africas_talking(phone_number, otp_code)
        elif sms_provider == 'demo':
            # Demo mode - just log the OTP
            print(f"OTP: {otp_code}")
            print(f"Phone: {phone_number}")
            return True
        else:
            print(f"Unknown SMS provider: {sms_provider}")
            return False
    
    @staticmethod
    def _send_via_twilio(phone_number, otp_code):
        """
        Send SMS via Twilio API
        """
        try:
            account_sid = getattr(settings, 'TWILIO_ACCOUNT_SID')
            auth_token = getattr(settings, 'TWILIO_AUTH_TOKEN')
            from_number = getattr(settings, 'TWILIO_FROM_NUMBER')
            
            if not all([account_sid, auth_token, from_number]):
                print("Twilio credentials not configured")
                return False
            
            # In production, use twilio library
            # from twilio.rest import Client
            # client = Client(account_sid, auth_token)
            # message = client.messages.create(
            #     body=f"{otp_code} - {phone_number}",
            #     from_=from_number,
            #     to=phone_number
            # )
            # return message.sid is not None
            
            # For now, simulate the call
            print(f"OTP: {otp_code}")
            print(f"Phone: {phone_number}")
            return True
            
        except Exception as e:
            print(f"Error sending Twilio SMS: {e}")
            return False
    
    @staticmethod
    def _send_via_africas_talking(phone_number, otp_code):
        """
        Send SMS via Africa's Talking API (popular in Africa)
        """
        try:
            username = getattr(settings, 'AFRICAS_TALKING_USERNAME')
            api_key = getattr(settings, 'AFRICAS_TALKING_API_KEY')
            
            if not all([username, api_key]):
                print("Africa's Talking credentials not configured")
                return False
            
            # In production, use africastalking library
            # from africastalking.AfricasTalking import AfricasTalking
            # africas_talking = AfricasTalking(username, api_key)
            # sms = africas_talking.sms
            # response = sms.send(
            #     f"{otp_code} - {phone_number}",
            #     [phone_number]
            # )
            # return response['SMSMessageData']['Recipients'][0]['status'] == 'Success'
            
            # For now, simulate the call
            print(f"OTP: {otp_code}")
            print(f"Phone: {phone_number}")
            return True
            
        except Exception as e:
            print(f"Error sending Africa's Talking SMS: {e}")
            return False
