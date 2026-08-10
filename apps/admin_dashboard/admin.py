"""
Admin configuration for admin dashboard
"""
from django.contrib import admin
from .models import SystemStats, SecurityAlert


@admin.register(SystemStats)
class SystemStatsAdmin(admin.ModelAdmin):
    list_display = ['recorded_at', 'total_users', 'active_users', 'total_dids', 'total_credentials']
    list_filter = ['recorded_at']
    readonly_fields = ['recorded_at']


@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ['title', 'severity', 'status', 'created_at', 'resolved_at']
    list_filter = ['severity', 'status', 'created_at']
    search_fields = ['title', 'description']
    readonly_fields = ['created_at', 'updated_at']
