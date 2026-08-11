# SSI Finance Inclusive - RDC

Système d'Identité Numérique Souveraine (Self-Sovereign Identity) pour l'inclusion financière en République Démocratique du Congo.

Mémoire de licence - Implémentation complète conforme aux standards W3C (DID Core, Verifiable Credentials) avec divulgation sélective (SD-JWT).

## 🎯 Objectifs

Ce système implémente une architecture SSI complète avec :

- **Séparation Compte Applicatif ≠ Identité SSI** : L'admin gère l'activation des comptes sans accès aux clés privées des Holders
- **Passphrase de Portefeuille Dédiée** : Chiffrement AES-256-GCM des clés privées, passphrase jamais stockée en base
- **DID Self-Certifying** : Généré uniquement à partir de la clé publique (format `did:ssi:base58:z<multihash>`)
- **Credentials W3C VC** : Format JSON-LD complet avec divulgation sélective SD-JWT
- **Trust Anchors** : Validation par admin des Issuers et Verifiers
- **QR Code Backend** : Génération de QR codes côté serveur avec librairie Python qrcode
- **OTP Simplifié** : Affichage de l'OTP dans le terminal pour le développement

## 🏗️ Architecture

### Stack Technique

- **Backend** : Django 5.0
- **Frontend** : HTMX 1.9 + Bootstrap 5
- **Base de Données** : PostgreSQL 15+ (SQLite en dev)
- **Cryptographie** : cryptography 42.0.7 + PyJWT 2.8.0
- **Hashage** : multihash + base58
- **Cache** : Django Cache Framework
- **QR Code** : qrcode Python library
- **Middleware** : RBAC, Session timeout, User preferences

### Structure du Projet

```
ssi_finance_inclusive/
├── manage.py
├── requirements.txt
├── .env
├── config/
│   ├── settings.py
│   ├── urls.py
│   └── wsgi.py
├── apps/
│   ├── accounts/                    # Authentification applicative (OTP)
│   │   ├── models.py              # CustomUser
│   │   ├── services.py            # EmailService (OTP)
│   │   ├── middleware.py          # RBAC, Session, Preferences
│   │   └── permissions.py         # require_admin, require_holder, etc.
│   ├── ssi/                         # Cœur SSI (DID, VC, SD-JWT)
│   │   ├── models.py              # DID, Schema, VerifiableCredential, etc.
│   │   ├── views.py               # 18 cas d'utilisation
│   │   ├── services.py            # DIDManager, SchemaManager, etc.
│   │   ├── crypto.py              # SSICrypto (RSA, AES, JWT)
│   │   └── urls.py                # Routes SSI
│   ├── financial/                   # Inclusion financière (KYC, prêts)
│   └── admin_dashboard/             # Supervision et audit
├── templates/                       # Templates Bootstrap 5
│   ├── accounts/
│   ├── ssi/
│   ├── financial/
│   └── admin_dashboard/
├── static/                          # CSS, JS
│   ├── css/
│   │   └── dark-theme.css         # Thème sombre
│   └── js/
└── tests/                           # Tests unitaires
```

## 📦 Installation

### Prérequis

- Python 3.10+
- pip
- PostgreSQL 15+ (optionnel, SQLite utilisé par défaut)

### Étapes d'installation

1. **Cloner le repository**
```bash
cd /home/vicky-ituze/projets_info/ssi_congo
```

2. **Créer un environnement virtuel**
```bash
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate  # Windows
```

3. **Installer les dépendances**
```bash
pip install -r requirements.txt
```

4. **Configurer les variables d'environnement**
```bash
cp .env.example .env
# Éditer .env avec vos configurations
```

Variables d'environnement requises :
```env
SECRET_KEY=django-insecure-change-this-in-production
DEBUG=True
ALLOWED_HOSTS=localhost,127.0.0.1
DATABASE_URL=sqlite:///db.sqlite3
BASE_URL=http://localhost:8000
DEFAULT_FROM_EMAIL=noreply@ssi-finance.rdc
```

5. **Exécuter les migrations**
```bash
python3 manage.py makemigrations
python3 manage.py migrate
```

6. **Créer un superutilisateur**
```bash
python3 manage.py createsuperuser
```

7. **Lancer le serveur de développement**
```bash
python3 manage.py runserver
```

8. **Accéder à l'application**
```
http://localhost:8000
```

## 🔐 Fonctionnalités de Sécurité

### Cryptographie

- **Génération de clés** : RSA-2048
- **Chiffrement** : AES-256-GCM pour les clés privées
- **Signatures** : RSA PKCS1v15 + SHA-256
- **JWT** : RS256 pour les tokens
- **Hashage** : SHA-256 avec sels pour SD-JWT

### Séparation des Responsabilités

- **Admin** : Active les comptes, valide les trust anchors, supervise le système
- **Holder** : Crée son DID, gère son portefeuille, présente des credentials
- **Issuer** : Crée des schémas, émet des credentials, révoque des credentials
- **Verifier** : Demande des présentations, vérifie des credentials

### Passphrase vs OTP

- **OTP téléphone** : Uniquement pour l'authentification applicative
- **Passphrase wallet** : Déverrouillage des clés SSI, jamais stockée en base

### Middleware RBAC

Le système utilise un middleware de contrôle d'accès basé sur les rôles (RBAC) :

- **Holder** : Accès à `/ssi/holder/`, `/ssi/did/`, `/financial/`
- **Issuer** : Accès à `/ssi/issuer/`, `/ssi/did/`
- **Verifier** : Accès à `/ssi/verifier/`, `/ssi/did/`
- **Admin** : Accès à `/admin_dashboard/`, `/ssi/did/`, `/admin/`

Les préfixes bloqués empêchent l'accès non autorisé aux zones réservées.

## 📋 18 Cas d'Utilisation

### Admin (4 cas)

1. **Gérer les utilisateurs** : Création, activation, désactivation
2. **Valider les Issuers/Verifiers** : Gestion des trust anchors
3. **Consulter les journaux d'audit** : Filtres avancés sur les logs
4. **Superviser le système** : Métriques, alertes, tendances

### Holder (6 cas)

1. **Créer un DID** : Génération de clés RSA avec passphrase
2. **Gérer son portefeuille** : Consulter, organiser les credentials
3. **Recevoir un credential** : Vérification signature, stockage
4. **Consulter ses credentials** : Filtres, détails
5. **Présenter un credential** : Sélection sélective SD-JWT
6. **Consulter l'historique** : Opérations SSI

### Issuer (5 cas)

1. **Créer un schéma** : Définition des attributs
2. **Modifier un schéma** : Nouvelle version
3. **Émettre un credential** : SD-JWT avec sels, signatures individuelles
4. **Révoquer un credential** : Avec registre de révocation
5. **Consulter les credentials émis** : Liste et détails

### Verifier (3 cas)

1. **Demander une présentation** : Critères de sélection
2. **Vérifier un credential** : Signature, expiration, révocation, SD-JWT
3. **Consulter les résultats** : Historique des vérifications

## 🔄 Flux Utilisateur Complet

### 1. Inscription et Connexion

```
Utilisateur → Page d'inscription → Formulaire téléphone
→ Envoi OTP (affiché dans terminal en dev)
→ Validation OTP → Création compte CustomUser
→ Redirection vers profil → Sélection user_type
→ Dashboard selon rôle
```

### 2. Création de DID

```
Utilisateur (holder/issuer/verifier) → Dashboard
→ Bouton "Créer mon DID" → Formulaire passphrase (min 12 caractères)
→ Confirmation passphrase → Optionnel service endpoint
→ Soumission → Génération clés RSA-2048
→ Chiffrement clé privée avec passphrase (AES-256-GCM)
→ Génération DID (did:ssi:base58:z<multihash>)
→ Création DID Document W3C
→ Stockage en base → Redirection dashboard
```

### 3. Émission de Credential (Issuer)

```
Issuer → Dashboard → Créer schéma
→ Définition attributs (nom, type, requis)
→ Sauvegarde schéma → Émettre credential
→ Sélection schéma → Sélection holder (par DID)
→ Remplissage attributs → Génération SD-JWT
→ Signature avec clé privée issuer
→ Envoi au holder → Stockage dans wallet holder
```

### 4. Présentation et Vérification

```
Holder → Dashboard → Consulter credentials
→ Sélection credential → Présenter
→ Choix attributs à révéler (divulgation sélective)
→ Génération présentation SD-JWT
→ Envoi au verifier

Verifier → Dashboard → Demander présentation
→ Réception présentation → Vérification signature
→ Vérification expiration → Vérification révocation
→ Vérification SD-JWT → Résultat (valid/invalid)
```

## 📊 Modèles de Données

### CustomUser (accounts)
- Compte applicatif séparé de l'identité SSI
- Authentification OTP
- Types : admin, holder, issuer, verifier
- Statut trust anchor pour Issuers/Verifiers
- Préférences : thème, langue, timezone

### DID (ssi)
- Format : `did:ssi:base58:z<multihash>`
- DID Document W3C complet
- Clé publique (PEM)
- Clé privée chiffrée (AES-256-GCM)
- Service endpoint optionnel
- Statut : active, deactivated

### Schema (ssi)
- Définition des attributs de credential
- Versioning
- Relation avec Issuer
- Métadonnées (création, modification)

### VerifiableCredential (ssi)
- Format W3C VC JSON-LD
- Support SD-JWT
- Signatures individuelles par attribut
- Statut : active, revoked, expired
- Relation avec Holder et Issuer

### SelectivePresentation (ssi)
- Présentation avec divulgation sélective
- Révélation d'attributs choisis
- Vérification SD-JWT
- Relation avec Holder et Verifier

## 📝 API REST

### Résolution DID

```
GET /ssi/api/resolve/<did_value>/
```

Response :
```json
{
  "did": "did:ssi:base58:z...",
  "didDocument": {...},
  "resolved": true
}
```

### Vérification DID

```
GET /ssi/api/verify/did/<did_value>/
```

Response :
```json
{
  "valid": true,
  "did": "did:ssi:base58:z...",
  "checks": {
    "format": true,
    "signature": true,
    "active": true
  }
}
```

### Vérification Signature

```
POST /ssi/api/verify/signature/
```

Request :
```json
{
  "data": "...",
  "signature": "...",
  "public_key": "..."
}
```

Response :
```json
{
  "valid": true,
  "algorithm": "RSA-SHA256"
}
```

### Vérification Credential

```
POST /ssi/api/verify/credential/
```

Request :
```json
{
  "credential": {...}
}
```

Response :
```json
{
  "valid": true,
  "checks": {
    "signature": true,
    "expiration": true,
    "revocation": true,
    "issuer": true
  }
}
```

### Vérification Présentation

```
POST /ssi/api/verify/presentation/
```

Request :
```json
{
  "presentation": {...}
}
```

Response :
```json
{
  "valid": true,
  "checks": {
    "signature": true,
    "sd_jwt": true,
    "holder": true
  }
}
```

### Vérification Révocation

```
POST /ssi/api/revocation/check/
```

Request :
```json
{
  "credential_id": "uuid"
}
```

Response :
```json
{
  "revoked": false,
  "revocation_list": [...]
}
```

## 🧪 Tests

### Exécuter tous les tests
```bash
python3 manage.py test
```

### Exécuter un module de tests spécifique
```bash
python3 manage.py test tests.test_crypto
python3 manage.py test tests.test_models
python3 manage.py test tests.test_services
python3 manage.py test tests.test_views
```

### Couverture de tests
```bash
pip install coverage
coverage run --source='.' manage.py test
coverage report
coverage html
```

## 🔧 Configuration

### Base de données PostgreSQL

Pour utiliser PostgreSQL au lieu de SQLite :

```env
DATABASE_URL=postgresql://user:password@localhost:5432/ssi_finance
```

Installer le driver :
```bash
pip install psycopg2-binary
```

### Cache Redis

Pour utiliser Redis comme cache :

```python
# config/settings.py
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.redis.RedisCache',
        'LOCATION': 'redis://127.0.0.1:6379/1',
    }
}
```

## 🚨 Sécurité en Production

1. **Changer le SECRET_KEY** : Utiliser une clé forte et unique
2. **DEBUG=False** : Toujours en production
3. **HTTPS** : Activer SSL/TLS
4. **ALLOWED_HOSTS** : Configurer avec votre domaine
5. **Base de données** : Utiliser PostgreSQL avec credentials forts
6. **Firewall** : Restreindre l'accès aux ports nécessaires
7. **Backups** : Sauvegardes régulières de la base de données
8. **Rate limiting** : Implémenter sur les endpoints sensibles
9. **CSRF protection** : Activée par défaut dans Django
10. **Session timeout** : 30 minutes par défaut

## 🎨 UI/UX

### Thème Sombre/Clair

Le système supporte un thème sombre avec :
- Palette de couleurs cohérente
- Contraste amélioré
- Design moderne
- Persistance des préférences utilisateur

### Responsive Design

L'interface est responsive et fonctionne sur :
- Desktop (1920x1080+)
- Tablettes (768x1024)
- Mobile (375x667+)

### Accessibilité

- Support WCAG 2.1 AA
- Navigation clavier
- Screen reader friendly
- Labels ARIA

## 🚀 Nouvelles Fonctionnalités (Propositions)

### 1. Portefeuille Multi-DID

Permettre aux utilisateurs de gérer plusieurs DIDs :
- Séparation contextuelle (personnel, professionnel)
- DID principal vs secondaires
- Gestion unifiée dans le dashboard

### 2. Backup et Restore du Portefeuille

- Génération de QR code pour backup
- Export chiffré du portefeuille
- Restauration via QR code ou fichier
- Recovery phrase optionnelle

### 3. Signature de Documents avec DID

- Upload de documents (PDF, images)
- Signature avec clé privée DID
- Vérification de signature par tiers
- Timestamping blockchain

### 4. Intégration Réseaux SSI

- Support Hyperledger Indy
- Support Sovrin
- Interopérabilité DIDComm
- Bridge entre réseaux

### 5. Notifications Push

- Notifications pour nouveaux credentials
- Alertes de révocation
- Rappels d'expiration
- Notifications de présentation

### 6. Tableau de Bord Analytics

- Statistiques d'utilisation
- Graphiques de tendances
- Métriques de performance
- Rapports exportables

## 🤝 Contribution

Ce projet est développé dans le cadre d'un mémoire de licence sur l'inclusion financière en RDC.

## 📄 Licence

Ce projet est à usage académique.

## 👥 Auteurs

- Développé pour un mémoire de licence
- Université : [À compléter]
- Année : 2024

## 📞 Support

Pour toute question ou problème, veuillez contacter le développeur ou créer une issue dans le repository.

## 🔗 Ressources

- [W3C DID Core](https://www.w3.org/TR/did-core/)
- [W3C Verifiable Credentials](https://www.w3.org/TR/vc-data-model/)
- [SD-JWT Specification](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt/)
- [Django Documentation](https://docs.djangoproject.com/)
- [HTMX Documentation](https://htmx.org/)
- [Bootstrap 5 Documentation](https://getbootstrap.com/docs/5.0/)

---

**Note** : Ce système est une implémentation de démonstration. Pour une utilisation en production, des audits de sécurité supplémentaires sont recommandés.
