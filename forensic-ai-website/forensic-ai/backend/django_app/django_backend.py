"""
ForensIQ — Django Application
Handles: Authentication, Audit Logs, User Management, Workflow Orchestration
"""

# ─────────────────────────────────────────────
# settings.py (embedded for single-file demo)
# ─────────────────────────────────────────────

DJANGO_SETTINGS = """
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get('FORENSIQ_SECRET_KEY', 'change-this-in-production-use-env-var')

DEBUG = os.environ.get('DEBUG', 'False') == 'True'

ALLOWED_HOSTS = ['localhost', '127.0.0.1', '0.0.0.0']

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'rest_framework_simplejwt',
    'corsheaders',
    'forensiq_app',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'corsheaders.middleware.CorsMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'forensiq_app.middleware.AuditLogMiddleware',
]

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'forensiq.db',
    }
}

REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ),
    'DEFAULT_PERMISSION_CLASSES': (
        'rest_framework.permissions.IsAuthenticated',
    ),
    'DEFAULT_THROTTLE_CLASSES': [
        'rest_framework.throttling.UserRateThrottle',
    ],
    'DEFAULT_THROTTLE_RATES': {
        'user': '100/hour',
    },
}

from datetime import timedelta
SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(hours=1),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),
    'ALGORITHM': 'HS256',
    'SIGNING_KEY': SECRET_KEY,
}

CORS_ALLOWED_ORIGINS = [
    'http://localhost:3000',
    'http://localhost:8080',
]

STATIC_URL = '/static/'
MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
"""

# ─────────────────────────────────────────────
# models.py
# ─────────────────────────────────────────────

MODELS_PY = """
from django.db import models
from django.contrib.auth.models import User
import uuid


class Organisation(models.Model):
    name = models.CharField(max_length=255)
    sector = models.CharField(max_length=100, choices=[
        ('law_enforcement', 'Law Enforcement'),
        ('banking', 'Banking & Finance'),
        ('insurance', 'Insurance'),
        ('government', 'Government Agency'),
        ('legal', 'Legal & Courts'),
        ('other', 'Other'),
    ])
    api_key = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    is_active = models.BooleanField(default=True)

    def __str__(self):
        return self.name


class AnalystProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='analyst_profile')
    organisation = models.ForeignKey(Organisation, on_delete=models.SET_NULL, null=True)
    badge_number = models.CharField(max_length=50, blank=True)
    clearance_level = models.IntegerField(default=1, choices=[
        (1, 'Basic'),
        (2, 'Intermediate'),
        (3, 'Senior'),
        (4, 'Supervisor'),
    ])
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.username} ({self.organisation})"


class AnalysisCase(models.Model):
    STATUS_CHOICES = [
        ('queued', 'Queued'),
        ('processing', 'Processing'),
        ('complete', 'Complete'),
        ('failed', 'Failed'),
        ('appealed', 'Under Appeal'),
    ]

    VERDICT_CHOICES = [
        ('authentic', 'Authentic'),
        ('suspicious', 'Suspicious'),
        ('likely_manipulated', 'Likely Manipulated'),
        ('manipulated', 'Manipulated'),
        ('inconclusive', 'Inconclusive'),
        ('pending', 'Pending'),
    ]

    reference_id = models.CharField(max_length=50, unique=True, editable=False)
    submitted_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name='submitted_cases')
    organisation = models.ForeignKey(Organisation, on_delete=models.SET_NULL, null=True)

    document_filename = models.CharField(max_length=255)
    document_hash_sha256 = models.CharField(max_length=64, db_index=True)
    document_type = models.CharField(max_length=50)

    status = models.CharField(max_length=30, choices=STATUS_CHOICES, default='queued')
    verdict = models.CharField(max_length=30, choices=VERDICT_CHOICES, default='pending')
    confidence_score = models.FloatField(null=True, blank=True)

    # Module scores
    metadata_score = models.FloatField(null=True, blank=True)
    image_forensics_score = models.FloatField(null=True, blank=True)
    signature_score = models.FloatField(null=True, blank=True)
    text_ocr_score = models.FloatField(null=True, blank=True)

    # Blockchain
    blockchain_block_id = models.IntegerField(null=True, blank=True)
    blockchain_block_hash = models.CharField(max_length=64, blank=True)
    blockchain_timestamp = models.DateTimeField(null=True, blank=True)

    # Full analysis JSON
    analysis_json = models.JSONField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['document_hash_sha256']),
            models.Index(fields=['verdict', 'created_at']),
        ]

    def __str__(self):
        return f"{self.reference_id} — {self.verdict}"

    def save(self, *args, **kwargs):
        if not self.reference_id:
            import uuid
            from datetime import datetime
            self.reference_id = f"REF-{datetime.now().strftime('%Y%m')}-FF-{str(uuid.uuid4())[:4].upper()}"
        super().save(*args, **kwargs)


class AuditLog(models.Model):
    ACTION_CHOICES = [
        ('upload', 'Document Uploaded'),
        ('analyze', 'Analysis Initiated'),
        ('complete', 'Analysis Completed'),
        ('view_report', 'Report Viewed'),
        ('export_report', 'Report Exported'),
        ('login', 'User Login'),
        ('logout', 'User Logout'),
        ('api_call', 'API Call'),
    ]

    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    action = models.CharField(max_length=50, choices=ACTION_CHOICES)
    case = models.ForeignKey(AnalysisCase, on_delete=models.SET_NULL, null=True, blank=True)

    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    endpoint = models.CharField(max_length=255, blank=True)
    method = models.CharField(max_length=10, blank=True)

    details = models.JSONField(default=dict)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} | {self.user} | {self.action}"


class ForensicFinding(models.Model):
    SEVERITY_CHOICES = [
        ('INFO', 'Informational'),
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]

    case = models.ForeignKey(AnalysisCase, on_delete=models.CASCADE, related_name='findings')
    module = models.CharField(max_length=50)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    code = models.CharField(max_length=20, blank=True)
    description = models.TextField()
    evidence_data = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-severity', 'module']

    def __str__(self):
        return f"[{self.severity}] {self.module}: {self.code}"
"""

# ─────────────────────────────────────────────
# views.py (Django REST Framework API views)
# ─────────────────────────────────────────────

VIEWS_PY = """
from rest_framework import generics, status, permissions
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from django.utils import timezone
import requests
import json

from .models import AnalysisCase, AuditLog, ForensicFinding, AnalystProfile
from .serializers import (
    AnalysisCaseSerializer, AuditLogSerializer,
    ForensicFindingSerializer, UserSerializer
)

FLASK_BASE_URL = "http://localhost:5001"


class LoginView(generics.GenericAPIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        username = request.data.get('username')
        password = request.data.get('password')
        user = authenticate(username=username, password=password)

        if not user:
            AuditLog.objects.create(
                action='login',
                ip_address=get_client_ip(request),
                details={'username': username, 'result': 'failed'}
            )
            return Response({'error': 'Invalid credentials'}, status=status.HTTP_401_UNAUTHORIZED)

        refresh = RefreshToken.for_user(user)
        AuditLog.objects.create(
            user=user,
            action='login',
            ip_address=get_client_ip(request),
            details={'result': 'success'}
        )

        return Response({
            'access': str(refresh.access_token),
            'refresh': str(refresh),
            'user': UserSerializer(user).data,
        })


@api_view(['POST'])
@permission_classes([permissions.IsAuthenticated])
def submit_case(request):
    \"\"\"Submit a document for forensic analysis via Flask microservice.\"\"\"
    if 'file' not in request.FILES:
        return Response({'error': 'No file provided'}, status=status.HTTP_400_BAD_REQUEST)

    file = request.FILES['file']

    # Forward to Flask microservice
    try:
        flask_response = requests.post(
            f"{FLASK_BASE_URL}/api/analyze",
            files={'file': (file.name, file.read(), file.content_type)},
            timeout=60
        )
        flask_data = flask_response.json()
    except requests.RequestException as e:
        return Response({'error': f'Analysis service unavailable: {str(e)}'}, status=status.HTTP_503_SERVICE_UNAVAILABLE)

    if flask_response.status_code != 200:
        return Response({'error': 'Analysis failed', 'detail': flask_data}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    # Persist to Django DB
    verdict_data = flask_data.get('verdict', {})
    blockchain_data = flask_data.get('blockchain', {})

    case = AnalysisCase.objects.create(
        reference_id=flask_data.get('reference_id'),
        submitted_by=request.user,
        organisation=getattr(request.user, 'analyst_profile', None) and request.user.analyst_profile.organisation,
        document_filename=file.name,
        document_hash_sha256=flask_data.get('document_hash', ''),
        document_type=file.content_type,
        status='complete',
        verdict=verdict_data.get('verdict', 'inconclusive').lower(),
        confidence_score=verdict_data.get('weighted_score'),
        metadata_score=verdict_data.get('module_scores', {}).get('metadata'),
        image_forensics_score=verdict_data.get('module_scores', {}).get('image_forensics'),
        signature_score=verdict_data.get('module_scores', {}).get('signature_analysis'),
        text_ocr_score=verdict_data.get('module_scores', {}).get('text_ocr'),
        blockchain_block_id=blockchain_data.get('block_id'),
        blockchain_block_hash=blockchain_data.get('block_hash'),
        analysis_json=flask_data,
        completed_at=timezone.now(),
    )

    # Persist individual findings
    modules = flask_data.get('modules', {})
    for module_name, module_data in modules.items():
        for finding in module_data.get('findings', []):
            ForensicFinding.objects.create(
                case=case,
                module=module_name,
                severity=finding.get('severity', 'INFO'),
                code=finding.get('code', ''),
                description=finding.get('description', ''),
                evidence_data=finding,
            )

    # Audit log
    AuditLog.objects.create(
        user=request.user,
        action='analyze',
        case=case,
        ip_address=get_client_ip(request),
        details={
            'reference_id': case.reference_id,
            'verdict': case.verdict,
            'confidence': case.confidence_score,
        }
    )

    return Response(AnalysisCaseSerializer(case).data, status=status.HTTP_201_CREATED)


class CaseListView(generics.ListAPIView):
    serializer_class = AnalysisCaseSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        user = self.request.user
        qs = AnalysisCase.objects.all()
        if not user.is_staff:
            # Analysts see only their organisation's cases
            try:
                org = user.analyst_profile.organisation
                qs = qs.filter(organisation=org)
            except Exception:
                qs = qs.filter(submitted_by=user)
        return qs


class CaseDetailView(generics.RetrieveAPIView):
    serializer_class = AnalysisCaseSerializer
    permission_classes = [permissions.IsAuthenticated]
    queryset = AnalysisCase.objects.all()
    lookup_field = 'reference_id'

    def retrieve(self, request, *args, **kwargs):
        response = super().retrieve(request, *args, **kwargs)
        AuditLog.objects.create(
            user=request.user,
            action='view_report',
            case=self.get_object(),
            ip_address=get_client_ip(request),
        )
        return response


class AuditLogListView(generics.ListAPIView):
    serializer_class = AuditLogSerializer
    permission_classes = [permissions.IsAdminUser]
    queryset = AuditLog.objects.all()


@api_view(['GET'])
@permission_classes([permissions.IsAuthenticated])
def dashboard_stats(request):
    \"\"\"Aggregate statistics for the dashboard.\"\"\"
    from django.db.models import Count, Avg
    qs = AnalysisCase.objects.all()
    if not request.user.is_staff:
        try:
            qs = qs.filter(organisation=request.user.analyst_profile.organisation)
        except Exception:
            qs = qs.filter(submitted_by=request.user)

    stats = qs.aggregate(
        total=Count('id'),
        avg_confidence=Avg('confidence_score'),
    )
    verdict_breakdown = dict(qs.values_list('verdict').annotate(count=Count('id')))

    return Response({
        'total_cases': stats['total'],
        'avg_confidence': round(stats['avg_confidence'] or 0, 3),
        'verdict_breakdown': verdict_breakdown,
        'manipulation_rate': round(
            (verdict_breakdown.get('manipulated', 0) + verdict_breakdown.get('likely_manipulated', 0))
            / max(stats['total'], 1) * 100, 1
        ),
    })


def get_client_ip(request):
    x_forwarded = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded:
        return x_forwarded.split(',')[0]
    return request.META.get('REMOTE_ADDR')
"""

# ─────────────────────────────────────────────
# middleware.py
# ─────────────────────────────────────────────

MIDDLEWARE_PY = """
from .models import AuditLog

class AuditLogMiddleware:
    \"\"\"Automatically log all API calls to the audit trail.\"\"\"

    AUDIT_PATHS = ['/api/']

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        should_log = any(request.path.startswith(p) for p in self.AUDIT_PATHS)
        if should_log and hasattr(request, 'user') and request.user.is_authenticated:
            AuditLog.objects.create(
                user=request.user,
                action='api_call',
                ip_address=self._get_ip(request),
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                endpoint=request.path,
                method=request.method,
                details={'status_code': response.status_code},
            )

        return response

    def _get_ip(self, request):
        xff = request.META.get('HTTP_X_FORWARDED_FOR')
        return xff.split(',')[0] if xff else request.META.get('REMOTE_ADDR')
"""

# ─────────────────────────────────────────────
# urls.py
# ─────────────────────────────────────────────

URLS_PY = """
from django.contrib import admin
from django.urls import path, include
from rest_framework_simplejwt.views import TokenRefreshView
from . import views

forensiq_urls = [
    path('auth/login/', views.LoginView.as_view(), name='login'),
    path('auth/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('cases/', views.CaseListView.as_view(), name='case_list'),
    path('cases/submit/', views.submit_case, name='submit_case'),
    path('cases/<str:reference_id>/', views.CaseDetailView.as_view(), name='case_detail'),
    path('audit/', views.AuditLogListView.as_view(), name='audit_log'),
    path('dashboard/', views.dashboard_stats, name='dashboard_stats'),
]

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/', include(forensiq_urls)),
]
"""

# ─────────────────────────────────────────────
# Print file structure info
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("ForensIQ Django Application Structure")
    print("=" * 50)
    print("""
forensiq_django/
├── manage.py
├── forensiq_project/
│   ├── __init__.py
│   ├── settings.py      ← See DJANGO_SETTINGS above
│   ├── urls.py          ← See URLS_PY above
│   └── wsgi.py
└── forensiq_app/
    ├── __init__.py
    ├── models.py        ← See MODELS_PY above
    ├── views.py         ← See VIEWS_PY above
    ├── serializers.py
    ├── middleware.py    ← See MIDDLEWARE_PY above
    └── admin.py
    
Installation:
  pip install django djangorestframework djangorestframework-simplejwt django-cors-headers requests
  python manage.py makemigrations
  python manage.py migrate
  python manage.py createsuperuser
  python manage.py runserver 0.0.0.0:8000
""")
