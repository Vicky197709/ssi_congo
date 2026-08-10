"""
Admin configuration for accounts app
"""
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import CustomUser


class CustomUserAdmin(UserAdmin):
    """Admin pour CustomUser"""
    list_display = ['username', 'phone_number', 'user_type', 'is_active', 'is_trust_anchor', 'date_joined']
    list_filter = ['user_type', 'is_active', 'is_trust_anchor', 'date_joined']
    search_fields = ['username', 'phone_number', 'email']
    
    fieldsets = (
        (None, {'fields': ('username', 'password')}),
        ('Informations personnelles', {'fields': ('first_name', 'last_name', 'email')}),
        ('Informations SSI', {
            'fields': ('phone_number', 'user_type', 'is_trust_anchor')
        }),
        ('OTP', {
            'fields': ('otp_secret', 'otp_created_at', 'otp_attempts', 'otp_last_sent')
        }),
        ('Audit', {
            'fields': ('last_login_ip', 'last_activity')
        }),
        ('Permissions', {
            'fields': ('is_active', 'is_staff', 'is_superuser', 'groups', 'user_permissions'),
        }),
        ('Dates importantes', {'fields': ('last_login', 'date_joined')}),
    )
    
    readonly_fields = ['otp_created_at', 'otp_last_sent', 'last_activity']
    
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': ('username', 'phone_number', 'user_type', 'password1', 'password2'),
        }),
    )


admin.site.register(CustomUser, CustomUserAdmin)
