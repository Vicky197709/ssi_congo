"""
Forms for accounts app
"""
from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import UserCreationForm
from .models import CustomUser
from .validators import InputValidator

CustomUser = get_user_model()


class RegistrationForm(UserCreationForm):
    """
    Formulaire d'inscription
    """
    phone_number = forms.CharField(
        max_length=15,
        label='Numéro de téléphone',
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': '+243XXXXXXXXX'})
    )
    
    # Filtrer les choix pour exclure admin
    USER_TYPES_WITHOUT_ADMIN = [
        ('holder', 'Holder'),
        ('issuer', 'Issuer'),
        ('verifier', 'Verifier'),
    ]
    
    user_type = forms.ChoiceField(
        choices=USER_TYPES_WITHOUT_ADMIN,
        label='Type d\'utilisateur',
        widget=forms.Select(attrs={'class': 'form-control'})
    )
    
    class Meta:
        model = CustomUser
        fields = ['username', 'email', 'phone_number', 'user_type', 'password1', 'password2']
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.update({'class': 'form-control'})
        # Laisse la place au bouton afficher/masquer placé dans le champ
        for name in ('password1', 'password2'):
            self.fields[name].widget.attrs.update({'class': 'form-control pe-5'})
    
    def clean_username(self):
        username = self.cleaned_data.get('username')
        return InputValidator.validate_username(username)
    
    def clean_email(self):
        email = self.cleaned_data.get('email')
        return InputValidator.validate_email(email)
    
    def clean_phone_number(self):
        phone_number = self.cleaned_data.get('phone_number')
        return InputValidator.validate_phone_number(phone_number)


class OTPForm(forms.Form):
    """
    Formulaire de vérification OTP
    """
    otp_code = forms.CharField(
        max_length=6,
        label='Code OTP',
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': '123456'})
    )


class PhoneLoginForm(forms.Form):
    """
    Formulaire de connexion par téléphone
    """
    phone_number = forms.CharField(
        max_length=15,
        label='Numéro de téléphone',
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': '+243XXXXXXXXX'})
    )
    
    def clean_phone_number(self):
        phone_number = self.cleaned_data.get('phone_number')
        return InputValidator.validate_phone_number(phone_number)
