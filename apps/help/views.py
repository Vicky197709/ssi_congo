"""
Views for help app - User documentation
"""
from django.shortcuts import render


def index(request):
    """
    Help center index page
    """
    return render(request, 'help/index.html')


def getting_started(request):
    """
    Getting started guide
    """
    return render(request, 'help/getting_started.html')


def security(request):
    """
    Security and OTP guide
    """
    return render(request, 'help/security.html')


def wallet(request):
    """
    Wallet and DID guide
    """
    return render(request, 'help/wallet.html')


def credentials(request):
    """
    Credentials guide
    """
    return render(request, 'help/credentials.html')


def financial(request):
    """
    Financial services guide
    """
    return render(request, 'help/financial.html')


def faq(request):
    """
    FAQ page
    """
    return render(request, 'help/faq.html')
