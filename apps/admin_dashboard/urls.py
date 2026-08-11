"""
URL configuration for admin dashboard
"""
from django.urls import path
from . import views

app_name = 'admin_dashboard'

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('users/', views.manage_users, name='manage_users'),
    path('users/<int:user_id>/', views.user_detail, name='user_detail'),
    path('users/<int:user_id>/edit/', views.edit_user, name='edit_user'),
    path('users/<int:user_id>/delete/', views.delete_user, name='delete_user'),
    path('audit/', views.audit_logs, name='audit_logs'),
    path('audit/<int:log_id>/', views.audit_log_detail, name='audit_log_detail'),
    path('trust-anchors/', views.trust_anchors, name='trust_anchors'),
    path('trust-anchors/<int:user_id>/approve/', views.approve_trust_anchor, name='approve_trust_anchor'),
    path('trust-anchors/<int:user_id>/reject/', views.reject_trust_anchor, name='reject_trust_anchor'),
    path('security/', views.security_alerts, name='security_alerts'),
    path('security/<int:alert_id>/', views.security_alert_detail, name='security_alert_detail'),
    path('security/create/', views.create_security_alert, name='create_security_alert'),
    path('reports/', views.reports, name='reports'),
    path('reports/users/', views.user_report, name='user_report'),
    path('reports/credentials/', views.credential_report, name='credential_report'),
    path('reports/audit/', views.audit_report, name='audit_report'),
    path('settings/', views.admin_settings, name='admin_settings'),
    path('settings/system/', views.system_settings, name='system_settings'),
    path('settings/notifications/', views.notification_settings, name='notification_settings'),
    path('logs/', views.system_logs, name='system_logs'),
    path('logs/clear/', views.clear_logs, name='clear_logs'),
    path('analytics/', views.analytics_dashboard, name='analytics'),
]
