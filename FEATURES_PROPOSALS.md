# Propositions de Nouvelles Fonctionnalités - SSI Finance Inclusive

## 1. Portefeuille Multi-DID

### Description
Permettre aux utilisateurs de gérer plusieurs DIDs pour différents contextes (personnel, professionnel, gouvernement, etc.).

### Spécifications Techniques

#### Changements de Modèle de Données

**Modification du modèle DID existant :**
- Changer la relation `OneToOneField` en `ForeignKey` vers `CustomUser`
- Ajouter un champ `name` (CharField, max_length=100, blank=True)
- Ajouter un champ `is_primary` (BooleanField, default=False)
- Ajouter un champ `context` (CharField avec choices: personal, professional, government, other)

**Migration requise :**
```python
# apps/ssi/migrations/XXXX_multi_did_support.py
from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [
        ('ssi', 'existing_migration'),
    ]

    operations = [
        migrations.AlterField(
            model_name='did',
            name='user',
            field=models.ForeignKey(
                'accounts.CustomUser',
                on_delete=models.CASCADE,
                related_name='dids'
            ),
        ),
        migrations.AddField(
            model_name='did',
            name='name',
            field=models.CharField(max_length=100, blank=True),
        ),
        migrations.AddField(
            model_name='did',
            name='is_primary',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='did',
            name='context',
            field=models.CharField(
                max_length=50,
                choices=[
                    ('personal', 'Personnel'),
                    ('professional', 'Professionnel'),
                    ('government', 'Gouvernement'),
                    ('other', 'Autre')
                ],
                default='personal'
            ),
        ),
    ]
```

#### Nouvelles Vues

**Liste des DIDs de l'utilisateur :**
```python
# apps/ssi/views.py
@login_required
def my_dids(request):
    """Liste tous les DIDs de l'utilisateur"""
    dids = request.user.dids.filter(is_active=True).order_by('-is_primary', '-created_at')
    return render(request, 'ssi/my_dids.html', {'dids': dids})
```

**Création d'un DID supplémentaire :**
```python
@login_required
def create_additional_did(request):
    """Crée un DID supplémentaire avec contexte"""
    if request.method == 'POST':
        name = request.POST.get('name', '')
        context = request.POST.get('context', 'personal')
        passphrase = request.POST.get('passphrase')
        service_endpoint = request.POST.get('service_endpoint', '')
        
        did = DIDManager.create_did(
            request.user,
            passphrase,
            service_endpoint,
            name=name,
            context=context
        )
        
        messages.success(request, f'DID "{name}" créé avec succès')
        return redirect('ssi:my_dids')
    
    return render(request, 'ssi/create_additional_did.html')
```

**Définir DID principal :**
```python
@login_required
def set_primary_did(request, did_id):
    """Définit un DID comme principal"""
    did = get_object_or_404(DID, id=did_id, user=request.user)
    
    # Désactiver tous les autres DIDs principaux
    request.user.dids.update(is_primary=False)
    
    # Activer ce DID comme principal
    did.is_primary = True
    did.save()
    
    messages.success(request, f'DID "{did.name or did.did}" défini comme principal')
    return redirect('ssi:my_dids')
```

#### Nouveaux Templates

**ssi/my_dids.html :**
- Liste des DIDs avec cartes
- Indicateur visuel pour le DID principal
- Boutons pour définir comme principal, renommer, désactiver
- Filtres par contexte

**ssi/create_additional_did.html :**
- Formulaire avec nom personnalisé
- Sélection du contexte
- Passphrase spécifique à ce DID

#### Modifications des Vues Existantes

**Modification de create_did :**
- Ajouter le champ `name` et `context` au formulaire
- Définir automatiquement comme principal si c'est le premier DID

**Modification de my_did :**
- Rediriger vers my_dids si plusieurs DIDs existent
- Afficher le DID principal par défaut

### Avantages
- Séparation contextuelle des identités
- Flexibilité pour différents cas d'usage
- Meilleure gestion de la vie privée

### Risques
- Complexité accrue de l'interface
- Confusion potentielle pour les utilisateurs
- Nécessite des migrations de base de données

---

## 2. Backup et Restore du Portefeuille

### Description
Permettre aux utilisateurs de sauvegarder et restaurer leur portefeuille SSI via QR code ou fichier chiffré.

### Spécifications Techniques

#### Nouveau Modèle

**WalletBackup :**
```python
class WalletBackup(models.Model):
    """Sauvegarde chiffrée du portefeuille"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey('accounts.CustomUser', on_delete=models.CASCADE)
    backup_data = models.TextField()  # JSON chiffré
    backup_type = models.CharField(
        max_length=20,
        choices=[('qr', 'QR Code'), ('file', 'Fichier')]
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    recovery_phrase = models.CharField(max_length=255, blank=True)  # Optionnel
```

#### Nouvelles Vues

**Générer backup QR code :**
```python
@login_required
def generate_backup_qr(request):
    """Génère un QR code pour le backup du portefeuille"""
    dids = request.user.dids.all()
    backup_data = {
        'user_id': str(request.user.id),
        'dids': [{
            'did': did.did,
            'public_key': did.public_key,
            'private_key_encrypted': did.private_key_encrypted,
            'context': did.context,
            'name': did.name
        } for did in dids],
        'created_at': timezone.now().isoformat()
    }
    
    # Chiffrer avec une passphrase temporaire
    temp_passphrase = secrets.token_urlsafe(32)
    encrypted_backup = encrypt_backup_data(backup_data, temp_passphrase)
    
    # Générer QR code
    qr_data = json.dumps({
        'backup_id': str(uuid.uuid4()),
        'encrypted_data': encrypted_backup,
        'temp_passphrase': temp_passphrase
    })
    
    qr = qrcode.make(qr_data)
    buffer = BytesIO()
    qr.save(buffer, format='PNG')
    
    return HttpResponse(buffer.getvalue(), content_type='image/png')
```

**Exporter backup fichier :**
```python
@login_required
def export_backup_file(request):
    """Exporte le portefeuille en fichier chiffré"""
    dids = request.user.dids.all()
    backup_data = {
        'user_id': str(request.user.id),
        'username': request.user.username,
        'dids': [{
            'did': did.did,
            'public_key': did.public_key,
            'private_key_encrypted': did.private_key_encrypted,
            'context': did.context,
            'name': did.name
        } for did in dids],
        'created_at': timezone.now().isoformat()
    }
    
    # Chiffrer avec passphrase utilisateur
    passphrase = request.POST.get('passphrase')
    encrypted_backup = encrypt_backup_data(backup_data, passphrase)
    
    response = HttpResponse(encrypted_backup, content_type='application/json')
    response['Content-Disposition'] = 'attachment; filename="ssi_wallet_backup.json"'
    return response
```

**Restaurer depuis QR code :**
```python
@login_required
def restore_from_qr(request):
    """Restaure le portefeuille depuis un QR code"""
    if request.method == 'POST':
        qr_data = request.POST.get('qr_data')
        parsed = json.loads(qr_data)
        
        # Déchiffrer
        backup_data = decrypt_backup_data(
            parsed['encrypted_data'],
            parsed['temp_passphrase']
        )
        
        # Restaurer les DIDs
        for did_data in backup_data['dids']:
            DID.objects.create(
                user=request.user,
                did=did_data['did'],
                public_key=did_data['public_key'],
                private_key_encrypted=did_data['private_key_encrypted'],
                context=did_data['context'],
                name=did_data['name']
            )
        
        messages.success(request, 'Portefeuille restauré avec succès')
        return redirect('ssi:my_dids')
    
    return render(request, 'ssi/restore_qr.html')
```

#### Nouveaux Templates

**ssi/backup_wallet.html :**
- Options de backup (QR code, fichier)
- Génération de recovery phrase optionnelle
- Historique des backups

**ssi/restore_wallet.html :**
- Upload de fichier de backup
- Scan de QR code
- Validation avant restauration

### Avantages
- Récupération en cas de perte d'accès
- Migration entre appareils
- Sécurité renforcée avec recovery phrase

### Risques
- Complexité de la gestion des backups
- Risque de perte de la recovery phrase
- Nécessite un stockage sécurisé

---

## 3. Signature de Documents avec DID

### Description
Permettre aux utilisateurs de signer numériquement des documents avec leur clé privée DID et de vérifier les signatures.

### Spécifications Techniques

#### Nouveau Modèle

**DocumentSignature :**
```python
class DocumentSignature(models.Model):
    """Signature de document avec DID"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    did = models.ForeignKey(DID, on_delete=models.CASCADE)
    document_hash = models.CharField(max_length=255)  # SHA-256
    document_name = models.CharField(max_length=255)
    signature = models.TextField()  # Signature RSA
    signed_at = models.DateTimeField(auto_now_add=True)
    is_valid = models.BooleanField(default=True)
```

#### Nouvelles Vues

**Signer un document :**
```python
@login_required
def sign_document(request):
    """Signe un document avec le DID de l'utilisateur"""
    if request.method == 'POST':
        document = request.FILES.get('document')
        did_id = request.POST.get('did_id')
        passphrase = request.POST.get('passphrase')
        
        did = get_object_or_404(DID, id=did_id, user=request.user)
        
        # Calculer le hash du document
        document_hash = hashlib.sha256(document.read()).hexdigest()
        
        # Signer avec la clé privée
        private_key = did.get_private_key(passphrase)
        signature = SSICrypto.sign_data(private_key, {'hash': document_hash})
        
        # Sauvegarder la signature
        DocumentSignature.objects.create(
            did=did,
            document_hash=document_hash,
            document_name=document.name,
            signature=signature
        )
        
        messages.success(request, 'Document signé avec succès')
        return redirect('ssi:my_signatures')
    
    dids = request.user.dids.filter(is_active=True)
    return render(request, 'ssi/sign_document.html', {'dids': dids})
```

**Vérifier une signature :**
```python
@login_required
def verify_signature(request):
    """Vérifie la signature d'un document"""
    if request.method == 'POST':
        document = request.FILES.get('document')
        signature = request.POST.get('signature')
        did_value = request.POST.get('did')
        
        # Calculer le hash du document
        document_hash = hashlib.sha256(document.read()).hexdigest()
        
        # Récupérer le DID
        did = DID.objects.get(did=did_value)
        
        # Vérifier la signature
        is_valid = SSICrypto.verify_signature(
            did.public_key,
            {'hash': document_hash},
            signature
        )
        
        return render(request, 'ssi/verify_signature_result.html', {
            'is_valid': is_valid,
            'did': did,
            'document_name': document.name
        })
    
    return render(request, 'ssi/verify_signature.html')
```

#### Nouveaux Templates

**ssi/sign_document.html :**
- Upload de document
- Sélection du DID à utiliser
- Passphrase pour déverrouiller la clé privée

**ssi/my_signatures.html :**
- Liste des signatures
- Détails de chaque signature
- Téléchargement du document signé

**ssi/verify_signature.html :**
- Upload de document
- Input de la signature
- Input du DID du signataire

### Avantages
- Signature numérique légale et vérifiable
- Non-répudiation
- Intégrité des documents garantie

### Risques
- Complexité légale (reconnaissance juridique)
- Gestion des clés privées
- Stockage sécurisé des documents

---

## 4. Intégration Réseaux SSI

### Description
Permettre l'interopérabilité avec d'autres réseaux SSI comme Hyperledger Indy et Sovrin.

### Spécifications Techniques

#### Nouveau Modèle

**ExternalDID :**
```python
class ExternalDID(models.Model):
    """DID externe depuis d'autres réseaux SSI"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey('accounts.CustomUser', on_delete=models.CASCADE)
    did = models.CharField(max_length=255)
    network = models.CharField(
        max_length=50,
        choices=[
            ('hyperledger_indy', 'Hyperledger Indy'),
            ('sovrin', 'Sovrin'),
            ('ethereum', 'Ethereum DID'),
            ('polygon', 'Polygon DID')
        ]
    )
    did_document = models.JSONField()
    synced_at = models.DateTimeField(auto_now=True)
```

#### Intégration Hyperledger Indy

```python
# apps/ssi/integrations/hyperledger.py
import indy.crypto
import indy.did
import indy.ledger

class HyperledgerIndyIntegration:
    """Intégration avec Hyperledger Indy"""
    
    @staticmethod
    async def create_did():
        """Crée un DID sur Hyperledger Indy"""
        did, verkey = await indy.did.create_and_store_my_did(
            wallet_handle,
            json.dumps({'seed': None})
        )
        return did, verkey
    
    @staticmethod
    async def resolve_did(did):
        """Résout un DID sur Hyperledger Indy"""
        request = await indy.ledger.build_get_did_request(
            submitter_did,
            did
        )
        response = await indy.ledger.submit_request(pool_handle, request)
        return response
```

#### Intégration Sovrin

```python
# apps/ssi/integrations/sovrin.py
import requests

class SovrinIntegration:
    """Intégration avec Sovrin"""
    
    SOVRIN_RESOLVER = "https://resolver.sovrin.org/"
    
    @staticmethod
    def resolve_did(did):
        """Résout un DID sur Sovrin"""
        response = requests.get(f"{SovrinIntegration.SOVRIN_RESOLVER}{did}")
        return response.json()
    
    @staticmethod
    def verify_credential(credential):
        """Vérifie un credential Sovrin"""
        # Implémentation de la vérification
        pass
```

#### Nouvelles Vues

**Importer DID externe :**
```python
@login_required
def import_external_did(request):
    """Importe un DID depuis un réseau externe"""
    if request.method == 'POST':
        did = request.POST.get('did')
        network = request.POST.get('network')
        
        if network == 'sovrin':
            did_document = SovrinIntegration.resolve_did(did)
        elif network == 'hyperledger_indy':
            did_document = await HyperledgerIndyIntegration.resolve_did(did)
        
        ExternalDID.objects.create(
            user=request.user,
            did=did,
            network=network,
            did_document=did_document
        )
        
        messages.success(request, f'DID {did} importé depuis {network}')
        return redirect('ssi:external_dids')
    
    return render(request, 'ssi/import_external_did.html')
```

#### Nouveaux Templates

**ssi/external_dids.html :**
- Liste des DIDs externes
- Filtres par réseau
- Synchronisation manuelle

**ssi/import_external_did.html :**
- Formulaire d'import
- Sélection du réseau
- Validation du DID

### Avantages
- Interopérabilité entre réseaux
- Adoption plus large
- Flexibilité pour les utilisateurs

### Risques
- Dépendance à des réseaux externes
- Complexité de l'intégration
- Problèmes de synchronisation

---

## 5. Notifications Push

### Description
Envoyer des notifications push pour les événements importants (nouveaux credentials, révocations, expirations, présentations).

### Spécifications Techniques

#### Nouveau Modèle

**Notification :**
```python
class Notification(models.Model):
    """Notification push"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey('accounts.CustomUser', on_delete=models.CASCADE)
    title = modelsCharField(max_length=255)
    message = models.TextField()
    notification_type = models.CharField(
        max_length=50,
        choices=[
            ('credential', 'Nouveau Credential'),
            ('revocation', 'Révocation'),
            ('expiration', 'Expiration'),
            ('presentation', 'Présentation'),
            ('system', 'Système')
        ]
    )
    is_read = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    related_credential = models.ForeignKey(
        'VerifiableCredential',
        on_delete=models.SET_NULL,
        null=True,
        blank=True
    )
```

#### Service de Notifications

```python
# apps/ssi/services/notifications.py
from django_push_notifications import push_notifications

class NotificationService:
    """Service de gestion des notifications"""
    
    @staticmethod
    def send_notification(user, title, message, notification_type, related_credential=None):
        """Envoie une notification push"""
        # Créer la notification en base
        notification = Notification.objects.create(
            user=user,
            title=title,
            message=message,
            notification_type=notification_type,
            related_credential=related_credential
        )
        
        # Envoyer notification push (si device token enregistré)
        if hasattr(user, 'device_token') and user.device_token:
            push_notifications.send_push_notification(
                user.device_token,
                title=title,
                message=message
            )
        
        return notification
    
    @staticmethod
    def notify_new_credential(credential):
        """Notifie l'utilisateur d'un nouveau credential"""
        NotificationService.send_notification(
            user=credential.holder.user,
            title="Nouveau Credential Reçu",
            message=f"Vous avez reçu un nouveau credential: {credential.schema.name}",
            notification_type='credential',
            related_credential=credential
        )
    
    @staticmethod
    def notify_revocation(credential):
        """Notifie l'utilisateur d'une révocation"""
        NotificationService.send_notification(
            user=credential.holder.user,
            title="Credential Révoqué",
            message=f"Le credential {credential.schema.name} a été révoqué",
            notification_type='revocation',
            related_credential=credential
        )
    
    @staticmethod
    def notify_expiration(credential):
        """Notifie l'utilisateur d'une expiration imminente"""
        NotificationService.send_notification(
            user=credential.holder.user,
            title="Credential Expirant Bientôt",
            message=f"Le credential {credential.schema.name} expire bientôt",
            notification_type='expiration',
            related_credential=credential
        )
```

#### Nouvelles Vues

**Liste des notifications :**
```python
@login_required
def notifications(request):
    """Liste les notifications de l'utilisateur"""
    notifications = request.user.notifications.filter(
        is_read=False
    ).order_by('-created_at')
    
    return render(request, 'ssi/notifications.html', {
        'notifications': notifications
    })
```

**Marquer comme lu :**
```python
@login_required
def mark_notification_read(request, notification_id):
    """Marque une notification comme lue"""
    notification = get_object_or_404(
        Notification,
        id=notification_id,
        user=request.user
    )
    notification.is_read = True
    notification.save()
    
    return JsonResponse({'success': True})
```

#### Nouveaux Templates

**ssi/notifications.html :**
- Liste des notifications non lues
- Filtres par type
- Actions rapides (marquer comme lu, supprimer)

**ssi/notification_center.html :**
- Centre de notifications complet
- Historique
- Préférences de notification

### Avantages
- Communication temps réel
- Meilleure expérience utilisateur
- Réactivité aux événements

### Risques
- Dépendance à un service push
- Gestion des device tokens
- Coûts d'infrastructure

---

## 6. Tableau de Bord Analytics

### Description
Tableau de bord analytics pour les admins avec statistiques d'utilisation, graphiques de tendances, métriques de performance.

### Spécifications Techniques

#### Nouveau Modèle

**AnalyticsMetric :**
```python
class AnalyticsMetric(models.Model):
    """Métrique analytics"""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    metric_name = models.CharField(max_length=100)
    metric_value = models.FloatField()
    metric_type = models.CharField(
        max_length=50,
        choices=[
            ('count', 'Comptage'),
            ('percentage', 'Pourcentage'),
            ('average', 'Moyenne'),
            ('sum', 'Somme')
        ]
    )
    dimension = models.CharField(max_length=50, blank=True)  # Pour filtrer (ex: user_type)
    recorded_at = models.DateTimeField(auto_now_add=True)
```

#### Service Analytics

```python
# apps/admin_dashboard/services/analytics.py
from django.db.models import Count, Avg
from django.utils import timezone
from datetime import timedelta

class AnalyticsService:
    """Service d'analytics"""
    
    @staticmethod
    def get_user_statistics():
        """Statistiques des utilisateurs"""
        total_users = CustomUser.objects.count()
        active_users = CustomUser.objects.filter(is_active=True).count()
        
        by_type = CustomUser.objects.values('user_type').annotate(
            count=Count('id')
        )
        
        return {
            'total': total_users,
            'active': active_users,
            'inactive': total_users - active_users,
            'by_type': dict((item['user_type'], item['count']) for item in by_type)
        }
    
    @staticmethod
    def get_credential_statistics():
        """Statistiques des credentials"""
        total_credentials = VerifiableCredential.objects.count()
        active_credentials = VerifiableCredential.objects.filter(status='active').count()
        revoked_credentials = VerifiableCredential.objects.filter(status='revoked').count()
        expired_credentials = VerifiableCredential.objects.filter(status='expired').count()
        
        return {
            'total': total_credentials,
            'active': active_credentials,
            'revoked': revoked_credentials,
            'expired': expired_credentials
        }
    
    @staticmethod
    def get_usage_trends(days=30):
        """Tendances d'utilisation sur N jours"""
        start_date = timezone.now() - timedelta(days=days)
        
        # Nouveaux utilisateurs par jour
        new_users = CustomUser.objects.filter(
            date_joined__gte=start_date
        ).extra(
            {'date': 'date(date_joined)'}
        ).values('date').annotate(
            count=Count('id')
        ).order_by('date')
        
        # Credentials émis par jour
        credentials_issued = VerifiableCredential.objects.filter(
            issued_at__gte=start_date
        ).extra(
            {'date': 'date(issued_at)'}
        ).values('date').annotate(
            count=Count('id')
        ).order_by('date')
        
        return {
            'new_users': list(new_users),
            'credentials_issued': list(credentials_issued)
        }
    
    @staticmethod
    def get_performance_metrics():
        """Métriques de performance"""
        # Temps moyen de vérification
        # Taux de succès des vérifications
        # etc.
        pass
```

#### Nouvelles Vues

**Tableau de bord analytics :**
```python
@login_required
@require_admin
def analytics_dashboard(request):
    """Tableau de bord analytics"""
    user_stats = AnalyticsService.get_user_statistics()
    credential_stats = AnalyticsService.get_credential_statistics()
    usage_trends = AnalyticsService.get_usage_trends(days=30)
    
    return render(request, 'admin_dashboard/analytics.html', {
        'user_stats': user_stats,
        'credential_stats': credential_stats,
        'usage_trends': usage_trends
    })
```

#### Nouveaux Templates

**admin_dashboard/analytics.html :**
- Graphiques de tendances (Chart.js)
- Statistiques clés
- Filtres par période
- Export des données

**admin_dashboard/analytics_users.html :**
- Analytics détaillés utilisateurs
- Graphiques par type
- Taux de rétention

**admin_dashboard/analytics_credentials.html :**
- Analytics détaillés credentials
- Taux de révocation
- Distribution par type

### Avantages
- Visibilité sur l'utilisation
- Prise de décision basée sur les données
- Détection des tendances

### Risques
- Performance impactée par les requêtes analytics
- Complexité de l'implémentation
- Stockage des données analytics

---

## Priorités d'Implémentation

### Phase 1 (Immédiat)
1. **Notifications Push** - Impact utilisateur immédiat
2. **Tableau de Bord Analytics** - Visibilité pour les admins

### Phase 2 (Court terme)
3. **Backup et Restore du Portefeuille** - Sécurité renforcée
4. **Signature de Documents** - Fonctionnalité clé

### Phase 3 (Moyen terme)
5. **Portefeuille Multi-DID** - Flexibilité accrue
6. **Intégration Réseaux SSI** - Interopérabilité

---

## Notes d'Implémentation

- Toutes les nouvelles fonctionnalités doivent inclure des tests unitaires
- Documentation API pour chaque nouvelle endpoint
- Migration de base de données soigneusement planifiée
- Considérations de sécurité pour chaque fonctionnalité
- UI/UX cohérent avec l'existant
- Performance monitoring pour les analytics
