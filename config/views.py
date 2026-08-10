"""
Custom views for SSI Finance Inclusive
"""
from django.shortcuts import render
from django.http import HttpResponseNotFound, HttpResponseForbidden, HttpResponseServerError
from django.contrib.auth.decorators import login_required


def home(request):
    """
    Page d'accueil avec contenu
    Redirige les utilisateurs connectés vers leur dashboard approprié
    """
    if request.user.is_authenticated:
        # Rediriger vers le dashboard approprié selon le rôle
        if request.user.user_type == 'holder':
            from django.shortcuts import redirect
            return redirect('ssi:holder_dashboard')
        elif request.user.user_type == 'issuer':
            from django.shortcuts import redirect
            return redirect('ssi:issuer_dashboard')
        elif request.user.user_type == 'verifier':
            from django.shortcuts import redirect
            return redirect('ssi:verifier_dashboard')
        elif request.user.user_type == 'admin' or request.user.is_superuser:
            from django.shortcuts import redirect
            return redirect('admin_dashboard:dashboard')
    
    return render(request, 'home.html')


def custom_404(request, exception):
    """
    Custom 404 error handler
    """
    return render(request, '404.html', status=404)


def custom_403(request, exception):
    """
    Custom 403 error handler - Permission denied
    """
    return render(request, '403.html', status=403)


def custom_500(request):
    """
    Custom 500 error handler - Server error
    """
    return render(request, '500.html', status=500)
