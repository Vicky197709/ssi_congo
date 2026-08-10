"""
Input validation and sanitization for security
"""
import re
from django.core.exceptions import ValidationError
from django.utils.translation import gettext as _


class InputValidator:
    """Validator for user input sanitization"""
    
    @staticmethod
    def validate_phone_number(phone_number):
        """Validate phone number format (DRC format)"""
        if not phone_number:
            raise ValidationError(_("Le numéro de téléphone est requis"))
        
        # Remove spaces and special characters
        phone_cleaned = re.sub(r'[^\d+]', '', phone_number)
        
        # Accept both formats: +243XXXXXXXXX or just XXXXXXXXX (9 digits)
        if re.match(r'^\+243\d{9}$', phone_cleaned):
            return phone_cleaned
        elif re.match(r'^\d{9}$', phone_cleaned):
            # Add +243 prefix if only 9 digits provided
            return '+243' + phone_cleaned
        else:
            raise ValidationError(_("Format de numéro invalide. Format attendu: +243XXXXXXXXX ou XXXXXXXXX"))
    
    @staticmethod
    def validate_email(email):
        """Validate email format"""
        if not email:
            raise ValidationError(_("L'email est requis"))
        
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, email):
            raise ValidationError(_("Format d'email invalide"))
        
        return email.lower().strip()
    
    @staticmethod
    def validate_username(username):
        """Validate username format"""
        if not username:
            raise ValidationError(_("Le nom d'utilisateur est requis"))
        
        # Username: 3-30 characters, alphanumeric and underscores only
        if not re.match(r'^[a-zA-Z0-9_]{3,30}$', username):
            raise ValidationError(_("Le nom d'utilisateur doit contenir entre 3 et 30 caractères alphanumériques et underscores"))
        
        return username.strip()
    
    @staticmethod
    def sanitize_string(input_string, max_length=255):
        """Sanitize string input"""
        if not input_string:
            return ""
        
        # Remove potentially dangerous characters
        sanitized = re.sub(r'[<>"\']', '', input_string)
        
        # Trim and limit length
        sanitized = sanitized.strip()[:max_length]
        
        return sanitized
    
    @staticmethod
    def validate_otp(otp_code):
        """Validate OTP format (6 digits)"""
        if not otp_code:
            raise ValidationError(_("Le code OTP est requis"))
        
        if not re.match(r'^\d{6}$', otp_code):
            raise ValidationError(_("Le code OTP doit contenir exactement 6 chiffres"))
        
        return otp_code
    
    @staticmethod
    def validate_did(did):
        """Validate DID format"""
        if not did:
            raise ValidationError(_("Le DID est requis"))
        
        # Basic DID validation: did:method:identifier
        did_pattern = r'^did:[a-z0-9]+:[a-zA-Z0-9._-]+$'
        if not re.match(did_pattern, did):
            raise ValidationError(_("Format DID invalide"))
        
        return did.strip()
    
    @staticmethod
    def sanitize_json_field(field_value):
        """Sanitize JSON field input"""
        if not field_value:
            return {}
        
        # Basic sanitization for JSON fields
        if isinstance(field_value, str):
            # Remove script tags and other dangerous patterns
            sanitized = re.sub(r'<script.*?>.*?</script>', '', field_value, flags=re.IGNORECASE | re.DOTALL)
            sanitized = re.sub(r'on\w+\s*=', '', sanitized, flags=re.IGNORECASE)
            return sanitized
        
        return field_value
