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

## 🏗️ Architecture

### Stack Technique

- **Backend** : Django 5.0
- **Frontend** : HTMX 1.9 + Bootstrap 5
- **Base de Données** : PostgreSQL 15+ (SQLite en dev)
- **Cryptographie** : cryptography 42.0.7 + PyJWT 2.8.0
- **Hashage** : multihash + base58
- **Cache** : Django Cache Framework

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
│   ├── ssi/                         # Cœur SSI (DID, VC, SD-JWT)
│   ├── financial/                   # Inclusion financière (KYC, prêts)
│   └── admin_dashboard/             # Supervision et audit
├── templates/                       # Templates Bootstrap 5
├── static/                          # CSS, JS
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
python -m venv venv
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
```

5. **Exécuter les migrations**
```bash
python manage.py makemigrations
python manage.py migrate
```

6. **Créer un superutilisateur**
```bash
python manage.py createsuperuser
```

7. **Lancer le serveur de développement**
```bash
python manage.py runserver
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

## 🧪 Tests

### Exécuter tous les tests
```bash
python manage.py test
```

### Exécuter un module de tests spécifique
```bash
python manage.py test tests.test_crypto
python manage.py test tests.test_models
python manage.py test tests.test_services
python manage.py test tests.test_views
```

### Couverture de tests
```bash
pip install coverage
coverage run --source='.' manage.py test
coverage report
coverage html
```

## 📊 Modèles de Données

### CustomUser (accounts)
- Compte applicatif séparé de l'identité SSI
- Authentification OTP
- Types : admin, holder, issuer, verifier
- Statut trust anchor pour Issuers/Verifiers

### DID (ssi)
- Format : `did:ssi:base58:z<multihash>`
- DID Document W3C complet
- Clé publique (PEM)
- Clé privée chiffrée (AES-256-GCM)

### Schema (ssi)
- Définition des attributs de credential
- Versioning
- Relation avec Issuer

### VerifiableCredential (ssi)
- Format W3C VC JSON-LD
- Support SD-JWT
- Signatures individuelles par attribut
- Statut : active, revoked, expired

### SelectivePresentation (ssi)
- Présentation avec divulgation sélective
- Révélation d'attributs choisis
- Vérification SD-JWT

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

---

**Note** : Ce système est une implémentation de démonstration. Pour une utilisation en production, des audits de sécurité supplémentaires sont recommandés.
