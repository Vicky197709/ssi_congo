"""
Admin configuration for SSI app
"""
from django.contrib import admin
from .models import DID, Schema, VerifiableCredential, SelectivePresentation, PresentationRequest, RevocationRegistry, AuditLog


@admin.register(DID)
class DIDAdmin(admin.ModelAdmin):
    list_display = ['did', 'user', 'is_active', 'created_at', 'last_used']
    list_filter = ['is_active', 'created_at']
    search_fields = ['did', 'user__username']
    readonly_fields = ['did_document', 'public_key', 'private_key_encrypted', 'created_at', 'updated_at']


@admin.register(Schema)
class SchemaAdmin(admin.ModelAdmin):
    list_display = ['name', 'version', 'issuer', 'is_active', 'created_at']
    list_filter = ['is_active', 'created_at']
    search_fields = ['name', 'issuer__did']


@admin.register(VerifiableCredential)
class VerifiableCredentialAdmin(admin.ModelAdmin):
    list_display = ['id', 'schema', 'issuer', 'holder', 'status', 'issued_at', 'expires_at']
    list_filter = ['status', 'issued_at', 'expires_at']
    search_fields = ['id', 'issuer__did', 'holder__did']
    readonly_fields = ['credential_data', 'issued_at']


@admin.register(SelectivePresentation)
class SelectivePresentationAdmin(admin.ModelAdmin):
    list_display = ['id', 'holder', 'verifier', 'verified', 'created_at']
    list_filter = ['verified', 'created_at']
    search_fields = ['holder__did', 'verifier__did']
    readonly_fields = ['presentation_data', 'verification_details', 'created_at']


@admin.register(PresentationRequest)
class PresentationRequestAdmin(admin.ModelAdmin):
    list_display = ['id', 'verifier', 'target_holder', 'status', 'created_at', 'expires_at']
    list_filter = ['status', 'created_at']
    search_fields = ['verifier__did', 'target_holder__did']


@admin.register(RevocationRegistry)
class RevocationRegistryAdmin(admin.ModelAdmin):
    list_display = ['credential', 'revoked_by', 'revoked_at']
    list_filter = ['revoked_at']
    search_fields = ['credential__id', 'revoked_by__did']
    readonly_fields = ['revoked_at', 'revocation_proof']


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ['action', 'user', 'timestamp', 'ip_address']
    list_filter = ['action', 'timestamp']
    search_fields = ['user__username', 'details', 'ip_address']
    readonly_fields = ['timestamp', 'ip_address', 'user_agent', 'session_id']
