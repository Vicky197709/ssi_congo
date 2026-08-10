"""
URL configuration for help app
"""
from django.urls import path
from . import views

app_name = 'help'

urlpatterns = [
    path('', views.index, name='index'),
    path('getting-started/', views.getting_started, name='getting_started'),
    path('security/', views.security, name='security'),
    path('wallet/', views.wallet, name='wallet'),
    path('credentials/', views.credentials, name='credentials'),
    path('financial/', views.financial, name='financial'),
    path('faq/', views.faq, name='faq'),
]
