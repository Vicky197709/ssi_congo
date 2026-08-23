"""
Views for admin dashboard
Supervision, audit, validation trust anchors
"""
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.utils import timezone
from django.db.models import Q
from datetime import datetime, timedelta
from apps.ssi.models import AuditLog
from .services import AdminService
from .models import SecurityAlert
from apps.accounts.permissions import require_admin

CustomUser = get_user_model()


@login_required
@require_admin
def dashboard(request):
    """
    Dashboard admin - Supervision système
    Cas d'utilisation 4: Admin - Superviser le système
    """
    stats = AdminService.get_system_stats()
    user_stats = AdminService.get_user_stats()
    recent_activity = AdminService.get_recent_activity(limit=20)
    security_alerts = AdminService.get_security_alerts(status='open')
    
    return render(request, 'admin_dashboard/dashboard.html', {
        'stats': stats,
        'user_stats': user_stats,
        'recent_activity': recent_activity,
        'security_alerts': security_alerts
    })


@login_required
@require_admin
def manage_users(request):
    """
    Gestion des utilisateurs
    Cas d'utilisation 1: Admin - Gérer les utilisateurs
    """
    users = CustomUser.objects.all().order_by('-date_joined')
    
    # Appliquer les filtres
    search = request.GET.get('search', '')
    user_type = request.GET.get('user_type', '')
    status = request.GET.get('status', '')
    trust = request.GET.get('trust', '')
    
    if search:
        users = users.filter(
            Q(username__icontains=search) |
            Q(email__icontains=search)
        )
    
    if user_type:
        users = users.filter(user_type=user_type)
    
    if status == 'active':
        users = users.filter(is_active=True)
    elif status == 'inactive':
        users = users.filter(is_active=False)
    
    if trust == 'trusted':
        users = users.filter(is_trust_anchor=True)
    elif trust == 'untrusted':
        users = users.filter(is_trust_anchor=False)
    
    today = timezone.now().date()
    new_users_today = users.filter(date_joined__gte=today).count()
    active_users = users.filter(is_active=True).count()
    trust_anchors = users.filter(is_trust_anchor=True).count()
    
    if request.method == 'POST':
        action = request.POST.get('action')
        user_id = request.POST.get('user_id')
        
        try:
            target_user = CustomUser.objects.get(id=user_id)
            
            if action == 'activate':
                target_user.is_active = True
                target_user.save()
                AuditLog.log(
                    user=request.user,
                    action='ADMIN_ACTIVATE_USER',
                    details=f"Activation du compte {target_user.username}",
                    request=request
                )
                messages.success(request, f'Compte {target_user.username} activé')
            
            elif action == 'deactivate':
                target_user.is_active = False
                target_user.save()
                AuditLog.log(
                    user=request.user,
                    action='ADMIN_DEACTIVATE_USER',
                    details=f"Désactivation du compte {target_user.username}",
                    request=request
                )
                messages.success(request, f'Compte {target_user.username} désactivé')
            
            elif action == 'validate_issuer':
                if target_user.user_type == 'issuer':
                    target_user.is_trust_anchor = True
                    target_user.save()
                    AuditLog.log(
                        user=request.user,
                        action='ADMIN_VALIDATE_ISSUER',
                        details=f"Issuer {target_user.username} validé comme trust anchor",
                        request=request
                    )
                    messages.success(request, f"{target_user.username} validé comme Issuer")
                else:
                    messages.error(request, "L'utilisateur doit être un Issuer")
            
            elif action == 'validate_verifier':
                if target_user.user_type == 'verifier':
                    target_user.is_trust_anchor = True
                    target_user.save()
                    AuditLog.log(
                        user=request.user,
                        action='ADMIN_VALIDATE_VERIFIER',
                        details=f"Verifier {target_user.username} validé comme trust anchor",
                        request=request
                    )
                    messages.success(request, f"{target_user.username} validé comme Verifier")
            
            elif action == 'revoke_trust':
                target_user.is_trust_anchor = False
                target_user.save()
                AuditLog.log(
                    user=request.user,
                    action='ADMIN_REVOKE_TRUST',
                    details=f"Révocation du statut trust anchor pour {target_user.username}",
                    request=request
                )
                messages.success(request, f"Trust anchor révoqué pour {target_user.username}")
            
        except CustomUser.DoesNotExist:
            messages.error(request, "Utilisateur introuvable")
        
        return redirect('admin_dashboard:manage_users')
    
    return render(request, 'admin_dashboard/users.html', {
        'users': users,
        'new_users_today': new_users_today,
        'active_users': active_users,
        'trust_anchors': trust_anchors,
        'today': today
    })


@login_required
@require_admin
def audit_logs(request):
    """
    Consulter les journaux d'audit
    Cas d'utilisation 3: Admin - Consulter les journaux d'audit
    """
    filters = {}
    
    # Appliquer les filtres
    action = request.GET.get('action')
    if action:
        filters['action'] = action
    
    date_from = request.GET.get('date_from')
    date_to = request.GET.get('date_to')
    if date_from:
        filters['date_from'] = datetime.strptime(date_from, '%Y-%m-%d')
    if date_to:
        filters['date_to'] = datetime.strptime(date_to, '%Y-%m-%d')
    
    logs = AdminService.get_audit_logs(filters)
    
    # Pagination simple
    page = int(request.GET.get('page', 1))
    per_page = 50
    start = (page - 1) * per_page
    end = start + per_page
    logs = logs[start:end]
    
    return render(request, 'admin_dashboard/audit_logs.html', {
        'logs': logs,
        'filters': filters
    })


@login_required
@require_admin
def trust_anchors(request):
    """
    Valider les Issuers/Verifiers (trust anchors)
    Cas d'utilisation 2: Admin - Valider les Issuers/Verifiers
    """
    issuers = CustomUser.objects.filter(user_type='issuer')
    verifiers = CustomUser.objects.filter(user_type='verifier')
    
    if request.method == 'POST':
        action = request.POST.get('action')
        user_id = request.POST.get('user_id')
        
        try:
            target_user = CustomUser.objects.get(id=user_id)
            
            if action == 'validate_issuer':
                if target_user.user_type == 'issuer':
                    target_user.is_trust_anchor = True
                    target_user.save()
                    AuditLog.log(
                        user=request.user,
                        action='ADMIN_VALIDATE_ISSUER',
                        details=f"Issuer {target_user.username} validé comme trust anchor",
                        request=request
                    )
                    messages.success(request, f"{target_user.username} validé comme Issuer")
                else:
                    messages.error(request, "L'utilisateur doit être un Issuer")
            
            elif action == 'validate_verifier':
                if target_user.user_type == 'verifier':
                    target_user.is_trust_anchor = True
                    target_user.save()
                    AuditLog.log(
                        user=request.user,
                        action='ADMIN_VALIDATE_VERIFIER',
                        details=f"Verifier {target_user.username} validé comme trust anchor",
                        request=request
                    )
                    messages.success(request, f"{target_user.username} validé comme Verifier")
                else:
                    messages.error(request, "L'utilisateur doit être un Verifier")
            
            elif action == 'revoke_trust':
                target_user.is_trust_anchor = False
                target_user.save()
                AuditLog.log(
                    user=request.user,
                    action='ADMIN_REVOKE_TRUST',
                    details=f"Révocation du statut trust anchor pour {target_user.username}",
                    request=request
                )
                messages.success(request, f"Trust anchor révoqué pour {target_user.username}")
            
        except CustomUser.DoesNotExist:
            messages.error(request, "Utilisateur introuvable")
        
        return redirect('admin_dashboard:trust_anchors')
    
    return render(request, 'admin_dashboard/trust_anchors.html', {
        'issuers': issuers,
        'verifiers': verifiers
    })


@login_required
@require_admin
def security_alerts(request):
    """
    Gérer les alertes de sécurité
    """
    alerts = AdminService.get_security_alerts()
    open_alerts = alerts.filter(status='open').count()
    resolved_alerts = alerts.filter(status='resolved').count()
    closed_alerts = alerts.filter(status='closed').count()
    
    # Récupérer la sévérité critique la plus haute
    critical_alert = alerts.filter(status='open').order_by('-severity').first()
    critical_severity = critical_alert.severity if critical_alert else '-'
    
    if request.method == 'POST':
        action = request.POST.get('action')
        alert_id = request.POST.get('alert_id')
        
        try:
            alert = SecurityAlert.objects.get(id=alert_id)
            
            if action == 'resolve':
                alert.status = 'resolved'
                alert.resolved_at = timezone.now()
                alert.save()
                messages.success(request, f'Alerte résolue: {alert.title}')
            
            elif action == 'close':
                alert.status = 'closed'
                alert.resolved_at = timezone.now()
                alert.save()
                messages.success(request, f'Alerte fermée: {alert.title}')
            
        except SecurityAlert.DoesNotExist:
            messages.error(request, "Alerte introuvable")
        
        return redirect('admin_dashboard:security_alerts')
    
    return render(request, 'admin_dashboard/security_alerts.html', {
        'alerts': alerts,
        'open_alerts': open_alerts,
        'resolved_alerts': resolved_alerts,
        'closed_alerts': closed_alerts,
        'critical_severity': critical_severity
    })


@login_required
@require_admin
def user_detail(request, user_id):
    """
    Détails d'un utilisateur
    """
    try:
        user = CustomUser.objects.get(id=user_id)
        user_logs = AuditLog.objects.filter(user=user).order_by('-timestamp')[:20]
        
        return render(request, 'admin_dashboard/user_detail.html', {
            'user': user,
            'user_logs': user_logs
        })
    except CustomUser.DoesNotExist:
        messages.error(request, "Utilisateur introuvable")
        return redirect('admin_dashboard:manage_users')


@login_required
@require_admin
def edit_user(request, user_id):
    """
    Modifier un utilisateur
    """
    try:
        user = CustomUser.objects.get(id=user_id)
        
        if request.method == 'POST':
            user.username = request.POST.get('username', user.username)
            user.email = request.POST.get('email', user.email)
            user.phone = request.POST.get('phone', user.phone)
            user.user_type = request.POST.get('user_type', user.user_type)
            
            if request.POST.get('is_active') == 'on':
                user.is_active = True
            else:
                user.is_active = False
            
            user.save()
            
            AuditLog.log(
                user=request.user,
                action='ADMIN_EDIT_USER',
                details=f"Modification du compte {user.username}",
                request=request
            )
            
            messages.success(request, f'Compte {user.username} modifié')
            return redirect('admin_dashboard:user_detail', user_id=user.id)
        
        return render(request, 'admin_dashboard/edit_user.html', {'user': user})
        
    except CustomUser.DoesNotExist:
        messages.error(request, "Utilisateur introuvable")
        return redirect('admin_dashboard:manage_users')


@login_required
@require_admin
def delete_user(request, user_id):
    """
    Supprimer un utilisateur avec confirmation
    """
    try:
        user = CustomUser.objects.get(id=user_id)
        
        if user == request.user:
            messages.error(request, "Vous ne pouvez pas supprimer votre propre compte")
            return redirect('admin_dashboard:manage_users')
        
        if request.method == 'POST':
            username = user.username
            user.delete()
            
            AuditLog.log(
                user=request.user,
                action='ADMIN_DELETE_USER',
                details=f"Suppression du compte {username}",
                request=request
            )
            
            messages.success(request, f'Compte {username} supprimé')
            return redirect('admin_dashboard:manage_users')
        
        # GET request - afficher la page de confirmation
        return render(request, 'admin_dashboard/delete_user_confirm.html', {'user': user})
        
    except CustomUser.DoesNotExist:
        messages.error(request, "Utilisateur introuvable")
        return redirect('admin_dashboard:manage_users')


@login_required
@require_admin
def audit_log_detail(request, log_id):
    """
    Détails d'un log d'audit
    """
    try:
        log = AuditLog.objects.get(id=log_id)
        return render(request, 'admin_dashboard/audit_log_detail.html', {'log': log})
    except AuditLog.DoesNotExist:
        messages.error(request, "Log introuvable")
        return redirect('admin_dashboard:audit_logs')


@login_required
@require_admin
def approve_trust_anchor(request, user_id):
    """
    Approuver un trust anchor
    """
    try:
        user = CustomUser.objects.get(id=user_id)
        user.is_trust_anchor = True
        user.save()
        
        AuditLog.log(
            user=request.user,
            action='ADMIN_APPROVE_TRUST_ANCHOR',
            details=f"Approbation trust anchor pour {user.username}",
            request=request
        )
        
        messages.success(request, f"{user.username} approuvé comme trust anchor")
        return redirect('admin_dashboard:trust_anchors')
        
    except CustomUser.DoesNotExist:
        messages.error(request, "Utilisateur introuvable")
        return redirect('admin_dashboard:trust_anchors')


@login_required
@require_admin
def reject_trust_anchor(request, user_id):
    """
    Rejeter un trust anchor
    """
    try:
        user = CustomUser.objects.get(id=user_id)
        user.is_trust_anchor = False
        user.save()
        
        AuditLog.log(
            user=request.user,
            action='ADMIN_REJECT_TRUST_ANCHOR',
            details=f"Rejet trust anchor pour {user.username}",
            request=request
        )
        
        messages.success(request, f"Trust anchor révoqué pour {user.username}")
        return redirect('admin_dashboard:trust_anchors')
        
    except CustomUser.DoesNotExist:
        messages.error(request, "Utilisateur introuvable")
        return redirect('admin_dashboard:trust_anchors')


@login_required
@require_admin
def security_alert_detail(request, alert_id):
    """
    Détails d'une alerte de sécurité
    """
    try:
        alert = SecurityAlert.objects.get(id=alert_id)
        return render(request, 'admin_dashboard/security_alert_detail.html', {'alert': alert})
    except SecurityAlert.DoesNotExist:
        messages.error(request, "Alerte introuvable")
        return redirect('admin_dashboard:security_alerts')


@login_required
@require_admin
def create_security_alert(request):
    """
    Créer une alerte de sécurité
    """
    if request.method == 'POST':
        title = request.POST.get('title')
        description = request.POST.get('description')
        severity = request.POST.get('severity')
        user_id = request.POST.get('user_id')
        
        try:
            user = CustomUser.objects.get(id=user_id) if user_id else None
            
            alert = AdminService.create_security_alert(
                title=title,
                description=description,
                severity=severity,
                user=user
            )
            
            AuditLog.log(
                user=request.user,
                action='ADMIN_CREATE_SECURITY_ALERT',
                details=f"Création alerte: {title}",
                request=request
            )
            
            messages.success(request, 'Alerte créée')
            return redirect('admin_dashboard:security_alerts')
            
        except CustomUser.DoesNotExist:
            messages.error(request, "Utilisateur introuvable")
    
    users = CustomUser.objects.all()
    return render(request, 'admin_dashboard/create_security_alert.html', {'users': users})


@login_required
@require_admin
def reports(request):
    """
    Page des rapports
    """
    return render(request, 'admin_dashboard/reports.html')


@login_required
@require_admin
def user_report(request):
    """
    Rapport utilisateurs
    """
    users = CustomUser.objects.all().order_by('-date_joined')
    return render(request, 'admin_dashboard/user_report.html', {'users': users})


@login_required
@require_admin
def credential_report(request):
    """
    Rapport credentials
    """
    from apps.ssi.models import VerifiableCredential
    credentials = VerifiableCredential.objects.all().order_by('-issued_at')
    return render(request, 'admin_dashboard/credential_report.html', {'credentials': credentials})


@login_required
@require_admin
def audit_report(request):
    """
    Rapport audit
    """
    logs = AuditLog.objects.all().order_by('-timestamp')
    return render(request, 'admin_dashboard/audit_report.html', {'logs': logs})


@login_required
@require_admin
def admin_settings(request):
    """
    Paramètres admin
    """
    return render(request, 'admin_dashboard/admin_settings.html')


@login_required
@require_admin
def system_settings(request):
    """
    Paramètres système
    """
    return render(request, 'admin_dashboard/system_settings.html')


@login_required
@require_admin
def notification_settings(request):
    """
    Paramètres notifications
    """
    return render(request, 'admin_dashboard/notification_settings.html')


@login_required
@require_admin
def system_logs(request):
    """
    Logs système
    """
    logs = AuditLog.objects.all().order_by('-timestamp')[:100]
    return render(request, 'admin_dashboard/system_logs.html', {'logs': logs})


@login_required
@require_admin
def clear_logs(request):
    """
    Nettoyer les logs
    """
    if request.method == 'POST':
        days = int(request.POST.get('days', 30))
        cutoff_date = timezone.now() - timedelta(days=days)
        
        deleted_count = AuditLog.objects.filter(timestamp__lt=cutoff_date).delete()[0]
        
        AuditLog.log(
            user=request.user,
            action='ADMIN_CLEAR_LOGS',
            details=f"Nettoyage logs: {deleted_count} entrées supprimées",
            request=request
        )
        
        messages.success(request, f'{deleted_count} logs supprimés')
        return redirect('admin_dashboard:system_logs')


@login_required
@require_admin
def analytics_dashboard(request):
    """
    Tableau de bord analytics
    """
    from apps.ssi.services_extra.analytics import AnalyticsService
    
    # Récupérer toutes les statistiques
    user_stats = AnalyticsService.get_user_statistics()
    credential_stats = AnalyticsService.get_credential_statistics()
    did_stats = AnalyticsService.get_did_statistics()
    presentation_stats = AnalyticsService.get_presentation_statistics()
    usage_trends = AnalyticsService.get_usage_trends(days=30)
    security_alerts = AnalyticsService.get_security_alerts()
    
    return render(request, 'admin_dashboard/analytics.html', {
        'user_stats': user_stats,
        'credential_stats': credential_stats,
        'did_stats': did_stats,
        'presentation_stats': presentation_stats,
        'usage_trends': usage_trends,
        'security_alerts': security_alerts
    })
