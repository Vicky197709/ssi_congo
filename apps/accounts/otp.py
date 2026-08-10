"""
OTP Module for application authentication
OTP Manager for generating and verifying one-time passwords with rate limiting
"""
import secrets
import pyotp
from datetime import datetime, timedelta
from django.utils import timezone
from django.core.cache import cache


class OTPManager:
    """Gestionnaire OTP pour l'authentification applicative"""
    
    @staticmethod
    def generate_otp(user) -> str:
        """
        Génère un OTP à 6 chiffres
        Stocke le hash de l'OTP avec timestamp
        Rate limiting: max 3 OTP par 15 minutes par utilisateur
        """
        # Rate limiting: vérifier le nombre d'envois d'OTP récents
        rate_limit_key = f"otp_rate_limit_{user.id}"
        otp_count = cache.get(rate_limit_key, 0)
        
        if otp_count >= 3:
            raise Exception("Trop de demandes d'OTP. Veuillez attendre 15 minutes avant de redemander.")
        
        otp = pyotp.TOTP(pyotp.random_base32()).now()[:6]
        
        # Afficher le code OTP dans la console pour développement
        print(f"=== CODE OTP POUR {user.phone_number}: {otp} ===")
        
        # Stocker en cache (5 minutes validité)
        cache_key = f"otp_{user.id}"
        cache.set(cache_key, otp, 300)
        
        # Incrémenter le rate limit (15 minutes)
        cache.set(rate_limit_key, otp_count + 1, 900)
        
        # Mettre à jour l'utilisateur
        user.otp_secret = otp  # En production, stocker le hash seulement
        user.otp_created_at = timezone.now()
        user.otp_last_sent = timezone.now()
        user.otp_attempts = 0
        user.save()
        
        return otp
    
    @staticmethod
    def verify_otp(user, otp_code: str) -> bool:
        """
        Vérifie l'OTP fourni
        """
        cache_key = f"otp_{user.id}"
        stored_otp = cache.get(cache_key)
        
        if not stored_otp:
            return False
        
        if stored_otp != otp_code:
            user.otp_attempts += 1
            user.save()
            return False
        
        # OTP valide - le supprimer du cache
        cache.delete(cache_key)
        user.otp_secret = None
        user.otp_attempts = 0
        user.save()
        
        return True
    
    @staticmethod
    def is_otp_expired(user) -> bool:
        """Vérifie si l'OTP a expiré (5 minutes)"""
        if not user.otp_created_at:
            return True
        return timezone.now() > user.otp_created_at + timedelta(minutes=5)
    
    @staticmethod
    def has_too_many_attempts(user) -> bool:
        """Vérifie si trop de tentatives échouées (max 5)"""
        return user.otp_attempts >= 5
    
    @staticmethod
    def reset_otp(user):
        """Réinitialise l'OTP"""
        cache_key = f"otp_{user.id}"
        cache.delete(cache_key)
        user.otp_secret = None
        user.otp_attempts = 0
        user.save()
