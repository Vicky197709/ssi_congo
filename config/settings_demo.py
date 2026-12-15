"""Settings de démonstration : mêmes réglages que le projet, base isolée.

Utilisé uniquement pour l'enregistrement vidéo et le jeu de données de
démonstration (soutenance/demo.sqlite3). Le fichier db.sqlite3 d'origine
n'est jamais touché.
"""
from config.settings import *  # noqa: F401,F403
from config.settings import BASE_DIR  # noqa: F401

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'soutenance' / 'demo.sqlite3',
    }
}
