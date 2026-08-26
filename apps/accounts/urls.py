"""
URL configuration for accounts app
"""
from django.urls import path
from . import views

app_name = 'accounts'

urlpatterns = [
    path('login/', views.login_view, name='login'),
    path('register/', views.register, name='register'),
    path('logout/', views.logout_view, name='logout'),
    path('otp/', views.verify_otp, name='otp'),
    path('profile/', views.profile, name='profile'),
    path('settings/', views.settings, name='settings'),
    path('update-profile/', views.update_profile, name='update_profile'),
    path('change-password/', views.change_password, name='change_password'),
    path('update-notifications/', views.update_notifications, name='update_notifications'),
    path('update-privacy/', views.update_privacy, name='update_privacy'),
    path('update-preferences/', views.update_preferences, name='update_preferences'),
    path('register-device-token/', views.register_device_token, name='register_device_token'),
    path('delete-account/', views.delete_account, name='delete_account'),
    path('activity-history/', views.activity_history, name='activity_history'),
    path('password-reset/', views.password_reset_request, name='password_reset'),
    path('password-reset/<uidb64>/<token>/', views.password_reset_confirm, name='password_reset_confirm'),
    path('password-reset/done/', views.password_reset_done, name='password_reset_done'),
    path('2fa/enable/', views.enable_2fa, name='enable_2fa'),
    path('2fa/disable/', views.disable_2fa, name='disable_2fa'),
]
