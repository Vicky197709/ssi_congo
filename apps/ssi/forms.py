"""
Forms for SSI app
"""
from django import forms
from .models import Schema


class CreateDIDForm(forms.Form):
    """Formulaire de création de DID"""
    passphrase = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control', 'placeholder': 'Au moins 12 caractères'}),
        label='Passphrase du portefeuille'
    )
    passphrase_confirm = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control', 'placeholder': 'Confirmer la passphrase'}),
        label='Confirmer la passphrase'
    )
    service_endpoint = forms.CharField(
        required=False,
        widget=forms.URLInput(attrs={'class': 'form-control', 'placeholder': 'https://...'}),
        label='Service Endpoint (optionnel)'
    )


class UnlockWalletForm(forms.Form):
    """Formulaire de déverrouillage du wallet"""
    passphrase = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control', 'placeholder': 'Votre passphrase'}),
        label='Passphrase'
    )


class CreateSchemaForm(forms.Form):
    """Formulaire de création de schéma"""
    name = forms.CharField(
        max_length=100,
        widget=forms.TextInput(attrs={'class': 'form-control'}),
        label='Nom du schéma'
    )
    version = forms.CharField(
        max_length=20,
        initial='1.0',
        widget=forms.TextInput(attrs={'class': 'form-control'}),
        label='Version'
    )
    description = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        label='Description'
    )
    attributes = forms.CharField(
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 3, 'placeholder': 'name,date_of_birth,address,...'}),
        label='Attributs (séparés par des virgules)'
    )


class IssueCredentialForm(forms.Form):
    """Formulaire d'émission de credential"""
    schema = forms.ModelChoiceField(
        queryset=Schema.objects.none(),
        widget=forms.Select(attrs={'class': 'form-control', 'hx-get': '/ssi/schema-attrs/', 'hx-target': '#attrs-container'}),
        label='Schéma'
    )
    holder_did = forms.CharField(
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'did:ssi:base58:...'}),
        label='DID du Holder'
    )
    expires_in_days = forms.IntegerField(
        initial=365,
        widget=forms.NumberInput(attrs={'class': 'form-control'}),
        label='Validité (jours)'
    )
    issuer_passphrase = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control'}),
        label='Votre passphrase'
    )


class RevokeCredentialForm(forms.Form):
    """Formulaire de révocation de credential"""
    reason = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
        label='Raison de la révocation'
    )
    issuer_passphrase = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control'}),
        label='Votre passphrase'
    )


class RequestPresentationForm(forms.Form):
    """Formulaire de demande de présentation"""
    holder_did = forms.CharField(
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'did:ssi:base58:...'}),
        label='DID du Holder'
    )
    purpose = forms.CharField(
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 2}),
        label='Purpose de la demande'
    )
    expires_in_hours = forms.IntegerField(
        initial=24,
        widget=forms.NumberInput(attrs={'class': 'form-control'}),
        label='Expiration (heures)'
    )
