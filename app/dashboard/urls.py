from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('download_csv/', views.download_csv, name='download_csv'),
    path('download_pdf/', views.download_pdf, name='download_pdf'),
]
