"""
URL configuration for SSI app
"""
from django.urls import path
from . import views

app_name = 'ssi'

urlpatterns = [
    # Holder URLs (6 cas)
    path('holder/', views.holder_dashboard, name='holder_dashboard'),
    path('holder/unlock-wallet/', views.unlock_wallet, name='unlock_wallet'),
    path('holder/wallet/', views.wallet, name='wallet'),
    path('holder/credential/<uuid:credential_id>/', views.credential_detail, name='credential_detail'),
    path('holder/credential/<uuid:credential_id>/export/', views.export_credential, name='export_credential'),
    path('holder/present/', views.present_credential, name='present_credential'),
    path('holder/presentation/<uuid:presentation_id>/', views.presentation_detail, name='presentation_detail'),
    path('holder/presentation/<uuid:presentation_id>/export/', views.export_presentation, name='export_presentation'),
    path('holder/history/', views.history, name='history'),
    path('holder/presentations/', views.my_presentations, name='my_presentations'),
    path('holder/requests/', views.presentation_requests, name='presentation_requests'),
    path('holder/requests/<uuid:request_id>/', views.respond_presentation_request, name='respond_presentation_request'),
    path('holder/requests/<uuid:request_id>/accept/', views.accept_presentation_request, name='accept_presentation_request'),
    path('holder/requests/<uuid:request_id>/reject/', views.reject_presentation_request, name='reject_presentation_request'),
    
    # Issuer URLs (5 cas)
    path('issuer/', views.issuer_dashboard, name='issuer_dashboard'),
    path('issuer/create-schema/', views.create_schema, name='create_schema'),
    path('issuer/schemas/', views.list_schemas, name='list_schemas'),
    path('issuer/schema/<uuid:schema_id>/', views.schema_detail, name='schema_detail'),
    path('issuer/schema/<uuid:schema_id>/modify/', views.modify_schema, name='modify_schema'),
    path('issuer/schema/<uuid:schema_id>/archive/', views.archive_schema, name='archive_schema'),
    path('issuer/issue/', views.issue_credential, name='issue_credential'),
    path('issuer/issued/', views.issued_credentials, name='issued_credentials'),
    path('issuer/revoke/<uuid:credential_id>/', views.revoke_credential, name='revoke_credential'),
    
    # Verifier URLs (3 cas)
    path('verifier/', views.verifier_dashboard, name='verifier_dashboard'),
    path('verifier/request/', views.request_presentation, name='request_presentation'),
    path('verifier/verify/<uuid:presentation_id>/', views.verify_presentation, name='verify_presentation'),
    path('verifier/result/<uuid:presentation_id>/', views.verification_result, name='verification_result'),
    path('verifier/verify-credential/', views.verify_credential, name='verify_credential'),
    path('verifier/history/', views.verification_history, name='verification_history'),
    
    # DID Management URLs
    path('did/create-did/', views.create_did, name='create_did'),
    path('did/my-did/', views.my_did, name='my_did'),
    path('did/qrcode/', views.generate_qrcode, name='generate_qrcode'),
    path('did/verify/', views.verify_did, name='verify_did'),
    path('did/deactivate/', views.deactivate_did, name='deactivate_did'),
    path('did/rotate/', views.did_rotate, name='did_rotate'),
    path('did/recover/', views.did_recover, name='did_recover'),
    path('did/export/', views.did_export, name='did_export'),
    
    # Wallet Management URLs
    path('wallet/settings/', views.wallet_settings, name='wallet_settings'),
    path('wallet/backup/', views.wallet_backup, name='wallet_backup'),
    path('wallet/import/', views.wallet_import, name='wallet_import'),
    path('wallet/export/', views.wallet_export, name='wallet_export'),
    path('wallet/unlock/', views.unlock_wallet, name='unlock_wallet'),
    
    # Credential Management URLs
    path('credentials/', views.wallet, name='wallet'),
    path('credentials/<uuid:credential_id>/', views.credential_detail, name='credential_detail'),
    path('credentials/<uuid:credential_id>/share/', views.credential_share, name='credential_share'),
    path('credentials/<uuid:credential_id>/verify/', views.credential_verify, name='credential_verify'),
    path('credentials/<uuid:credential_id>/revoke/', views.revoke_credential, name='revoke_credential'),
    path('credentials/<uuid:credential_id>/archive/', views.credential_archive, name='credential_archive'),
    path('credentials/<uuid:credential_id>/delete/', views.credential_delete, name='credential_delete'),
    path('credentials/<uuid:credential_id>/update/', views.credential_update, name='credential_update'),
    path('credentials/<uuid:credential_id>/restore/', views.credential_restore, name='credential_restore'),
    path('credentials/history/', views.credential_history, name='credential_history'),
    path('credentials/verify-status/', views.credential_verify_status, name='credential_verify_status'),
    
    # Schema Management URLs
    path('schemas/', views.list_schemas, name='list_schemas'),
    path('schemas/<uuid:schema_id>/', views.schema_detail, name='schema_detail'),
    path('schemas/<uuid:schema_id>/archive/', views.schema_archive, name='schema_archive'),
    path('schemas/<uuid:schema_id>/delete/', views.schema_delete, name='schema_delete'),
    path('schemas/<uuid:schema_id>/update/', views.schema_update, name='schema_update'),
    path('schemas/history/', views.schema_history, name='schema_history'),
    path('schemas/verify-status/', views.schema_verify_status, name='schema_verify_status'),
    
    # Presentation Management URLs
    path('presentations/', views.my_presentations, name='my_presentations'),
    path('presentations/<uuid:presentation_id>/', views.presentation_detail, name='presentation_detail'),
    path('presentations/<uuid:presentation_id>/share/', views.presentation_share, name='presentation_share'),
    path('presentations/<uuid:presentation_id>/verify/', views.presentation_verify, name='presentation_verify'),
    path('presentations/<uuid:presentation_id>/delete/', views.presentation_delete, name='presentation_delete'),
    path('presentations/<uuid:presentation_id>/update/', views.presentation_update, name='presentation_update'),
    path('presentations/verify-status/', views.presentation_verify_status, name='presentation_verify_status'),
    
    # API endpoints
    path('api/resolve/<str:did_value>/', views.api_resolve_did, name='api_resolve_did'),
    path('api/verify/did/<str:did_value>/', views.api_verify_did, name='api_verify_did'),
    path('api/verify/signature/', views.api_verify_signature, name='api_verify_signature'),
    path('api/verify/credential/', views.api_verify_credential, name='api_verify_credential'),
    path('api/verify/presentation/', views.api_verify_presentation, name='api_verify_presentation'),
    path('api/revocation/check/', views.api_check_revocation, name='api_check_revocation'),
    
    # Public API (no authentication required)
    path('public/did/<str:did_value>/', views.public_api_resolve_did, name='public_api_resolve_did'),
    
    # Search & Help (Modules 7-11)
    path('search/', views.search, name='search'),
    path('help/', views.help, name='help'),
    path('about/', views.about, name='about'),
    path('faq/', views.faq, name='faq'),
    path('contact/', views.contact, name='contact'),
    path('privacy/', views.privacy, name='privacy'),
    path('terms/', views.terms, name='terms'),
    
    # Notifications
    path('notifications/', views.notifications, name='notifications'),
    path('notifications/<uuid:notification_id>/read/', views.mark_notification_read, name='mark_notification_read'),
    path('notifications/mark-all-read/', views.mark_all_notifications_read, name='mark_all_notifications_read'),
    path('notifications/<uuid:notification_id>/delete/', views.delete_notification, name='delete_notification'),
    
    # Folder Management
    path('folders/create/', views.create_folder, name='create_folder'),
    path('folders/<uuid:folder_id>/edit/', views.edit_folder, name='edit_folder'),
    path('folders/<uuid:folder_id>/delete/', views.delete_folder, name='delete_folder'),
    path('credentials/<uuid:credential_id>/add-to-folder/<uuid:folder_id>/', views.add_credential_to_folder, name='add_credential_to_folder'),
    path('credentials/<uuid:credential_id>/remove-from-folder/', views.remove_credential_from_folder, name='remove_credential_from_folder'),
    
    # Tag Management
    path('credentials/<uuid:credential_id>/add-tag/', views.add_tag_to_credential, name='add_tag_to_credential'),
    path('credentials/<uuid:credential_id>/remove-tag/<str:tag>/', views.remove_tag_from_credential, name='remove_tag_from_credential'),
    
    # Credential Deletion
    path('credentials/<uuid:credential_id>/delete/', views.delete_credential, name='delete_credential'),
    
    # Credential Requests
    path('request-credential/', views.request_credential, name='request_credential'),
    path('my-requests/', views.my_credential_requests, name='my_credential_requests'),
    path('requests-received/', views.credential_requests_received, name='credential_requests_received'),
    path('requests/<uuid:request_id>/approve/', views.approve_credential_request, name='approve_credential_request'),
    path('requests/<uuid:request_id>/reject/', views.reject_credential_request, name='reject_credential_request'),
]
