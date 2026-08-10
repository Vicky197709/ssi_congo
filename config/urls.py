"""
URL configuration for SSI Finances project
"""
from django.contrib import admin
from django.urls import path, include
from rest_framework import permissions
from drf_yasg.views import get_schema_view
from drf_yasg import openapi
from . import views

schema_view = get_schema_view(
    openapi.Info(
        title="SSI Finances API",
        default_version='v1',
        description="API pour le système d'identité auto-souveraine pour l'inclusion financière en RDC",
        terms_of_service="https://www.google.com/policies/terms/",
        contact=openapi.Contact(email="contact@ssi-finance-congo.com"),
        license=openapi.License(name="BSD License"),
    ),
    public=True,
    permission_classes=(permissions.AllowAny,),
)

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.home, name='home'),
    path('accounts/', include('apps.accounts.urls')),
    path('ssi/', include('apps.ssi.urls')),
    path('financial/', include('apps.financial.urls')),
    path('admin-dashboard/', include('apps.admin_dashboard.urls')),
    path('help/', include('apps.help.urls')),
    
    # API Documentation
    path('swagger/', schema_view.with_ui('swagger', cache_timeout=0), name='schema-swagger-ui'),
    path('redoc/', schema_view.with_ui('redoc', cache_timeout=0), name='schema-redoc'),
    path('swagger.json', schema_view.without_ui(cache_timeout=0), name='schema-json'),
]
