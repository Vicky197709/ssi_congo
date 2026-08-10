"""
Admin configuration for financial app
"""
from django.contrib import admin
from .models import KYCRecord, LoanRequest, CreditScore, Transaction


@admin.register(KYCRecord)
class KYCRecordAdmin(admin.ModelAdmin):
    list_display = ['id', 'holder_did', 'full_name', 'status', 'created_at', 'expires_at']
    list_filter = ['status', 'created_at']
    search_fields = ['full_name', 'national_id', 'holder_did__did']


@admin.register(LoanRequest)
class LoanRequestAdmin(admin.ModelAdmin):
    list_display = ['id', 'holder_did', 'amount', 'status', 'credit_score', 'created_at']
    list_filter = ['status', 'created_at']
    search_fields = ['holder_did__did', 'purpose']


@admin.register(CreditScore)
class CreditScoreAdmin(admin.ModelAdmin):
    list_display = ['holder_did', 'score', 'get_rating', 'calculated_at']
    list_filter = ['calculated_at']
    search_fields = ['holder_did__did']


@admin.register(Transaction)
class TransactionAdmin(admin.ModelAdmin):
    list_display = ['id', 'loan', 'transaction_type', 'amount', 'created_at']
    list_filter = ['transaction_type', 'created_at']
    search_fields = ['loan__id']
