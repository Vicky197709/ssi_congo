"""
URL configuration for financial app
"""
from django.urls import path
from . import views

app_name = 'financial'

urlpatterns = [
    path('', views.financial_dashboard, name='dashboard'),
    
    # KYC URLs
    path('kyc/create/', views.create_kyc, name='create_kyc'),
    path('kyc/<uuid:kyc_id>/', views.kyc_detail, name='kyc_detail'),
    path('kyc/status/', views.kyc_status, name='kyc_status'),
    path('kyc/history/', views.kyc_history, name='kyc_history'),
    path('kyc/verify/<uuid:kyc_id>/', views.verify_kyc, name='verify_kyc'),
    path('kyc/admin/', views.kyc_admin, name='kyc_admin'),
    
    # Loan URLs
    path('loan/create/', views.create_loan_request, name='create_loan'),
    path('loan/<uuid:loan_id>/', views.loan_detail, name='loan_detail'),
    path('loan/my-requests/', views.my_loan_requests, name='my_loan_requests'),
    path('loan/<uuid:loan_id>/process/', views.process_loan, name='process_loan'),
    path('loan/history/', views.loan_history, name='loan_history'),
    path('loan/admin/', views.loan_admin, name='loan_admin'),
    path('loan/<uuid:loan_id>/repay/', views.repay_loan, name='repay_loan'),
    path('loan/<uuid:loan_id>/track/', views.track_repayments, name='track_repayments'),
    path('loan/simulate/', views.simulate_loan, name='simulate_loan'),
    
    # Credit Score URLs
    path('score/', views.credit_score, name='credit_score'),
    path('score/details/', views.credit_score_details, name='credit_score_details'),
    path('score/history/', views.credit_score_history, name='credit_score_history'),
    path('score/improve/', views.improve_credit_score, name='improve_credit_score'),
    
    # Financial Credentials URLs
    path('credential/issue/', views.issue_financial_credential, name='issue_financial_credential'),
    path('credentials/', views.financial_credentials, name='financial_credentials'),
    path('credential/present/', views.present_financial_credential, name='present_financial_credential'),
]
