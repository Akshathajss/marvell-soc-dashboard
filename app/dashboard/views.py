from django.shortcuts import render
from .models import Alert
from django.db.models import Count
import csv
from django.http import HttpResponse
from reportlab.pdfgen import canvas


# CSV download
def download_csv(request):
    alerts = Alert.objects.all().order_by('-timestamp')
    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="alerts.csv"'

    writer = csv.writer(response)
    writer.writerow(['Timestamp', 'Source IP', 'Threat Type', 'Severity', 'Status'])
    for alert in alerts:
        writer.writerow([alert.timestamp, alert.source_ip, alert.threat_type, alert.severity, alert.status])
    return response

# PDF download
def download_pdf(request):
    alerts = Alert.objects.all().order_by('-timestamp')
    response = HttpResponse(content_type='application/pdf')
    response['Content-Disposition'] = 'attachment; filename="alerts.pdf"'

    p = canvas.Canvas(response)
    p.setFont("Helvetica", 12)
    y = 800
    p.drawString(50, y, "SOC Alerts Report")
    y -= 30
    p.drawString(50, y, "Timestamp | Source IP | Threat Type | Severity | Status")
    y -= 20

    for alert in alerts:
        line = f"{alert.timestamp} | {alert.source_ip} | {alert.threat_type} | {alert.severity} | {alert.status}"
        p.drawString(50, y, line)
        y -= 20
        if y < 50:  # New page
            p.showPage()
            y = 800

    p.showPage()
    p.save()
    return response

def home(request):
    # Last 50 alerts
    alerts = Alert.objects.all().order_by('-timestamp')[:50]

    # Count of each threat type for Chart.js
    threat_counts = (
        Alert.objects.values('threat_type')
        .annotate(count=Count('threat_type'))
        .order_by('-count')
    )

    # Convert to lists for template
    threat_labels = [x['threat_type'] for x in threat_counts]
    threat_data = [x['count'] for x in threat_counts]

    # List of high severity
    high_severities = ["CRITICAL", "HIGH"]

    return render(request, "dashboard.html", {
        "alerts": alerts,
        "threat_labels": threat_labels,
        "threat_data": threat_data,
        "high_severities": high_severities
    })
