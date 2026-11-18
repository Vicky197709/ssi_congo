# Revue design & UI/UX — SSI Finances

> Audit réalisé sur l'état du dépôt et première passe de mise à niveau.
> Objectif : une interface de niveau « grand produit » (clarté, hiérarchie,
> cohérence, confiance), en conservant la palette et les composants existants.

---

## 1. Ce qui fonctionne déjà

- **Identité visuelle réelle** : palette « Ethos Identity » (bleu `#003178`, teal
  `#14696D`), typographies Manrope / Inter / JetBrains Mono, tokens d'espacement
  et d'élévation déjà déclarés.
- **Composants métier spécifiques** : carte de credential, badge ZKP, terminal de
  logs, indicateur hors-ligne — un vrai capital, rare dans un projet académique.
- **Shell applicatif** : navigation par rôle, breadcrumbs, toasts Django, HTMX avec
  barre de progression, thème sombre, préférences utilisateur.
- **Base responsive** et effort d'accessibilité (rôles ARIA, labels, `aria-current`).

## 2. Problèmes constatés

| # | Problème | Preuve |
|---|----------|--------|
| 1 | **Cascade CSS empilée** : `:root` redéclaré, `--primary-500` écrasé par `#2D5190`, `.card` défini deux fois (padding, `min-height: 160px`, hover), `--gradient-primary` réassigné | `static/css/design-system.css` l. 1-160 puis l. 2600+ |
| 2 | **Survol trompeur** : toutes les cartes se soulèvent de 6 px et projettent une grande ombre, y compris les cartes non cliquables ; les dashboards « sautent » au passage de la souris | `.card:hover` l. 543 |
| 3 | **Espacements cumulés** : padding de `.card` + padding de `.card-body`, `min-height` forcée → grands vides dans les dashboards | `holder_dashboard.html` |
| 4 | **Typographie non appliquée** : échelle déclarée mais titres en dur (2.5rem, 3.5rem), pas d'interlettrage, corps de texte 14/16 px selon les pages | `home.html`, styles inline |
| 5 | **Couleurs hors palette** : boutons Bootstrap bruts (`#28a745`, `#ffc107`, `#17a2b8`), graphiques Chart.js en `#0066cc` | `login.html`, `admin_dashboard/dashboard.html` |
| 6 | **Recherche non fonctionnelle** : champ sans `action` ni `name`, bouton sans comportement | ancien `base.html` |
| 7 | **Navigation** : aucun état actif, double « Accueil » pour un utilisateur connecté, sélecteur de langue factice (localStorage seul), barre surchargée sur mobile | ancien `base.html` |
| 8 | **Styles inline par page** : chaque écran réinvente ses cartes/boutons (`<style>` dans `login.html`, `home.html`, `holder_dashboard.html`) → conflits avec le design system | ~150 templates |
| 9 | **Trois mécanismes de thème concurrents** : préférence en base → CSS dédié, `localStorage` → `body.dark-mode`, `prefers-color-scheme` → `auto-theme.css`, avec des jeux de variables différents | `base.html`, `dark-theme.css`, `auto-theme.css` |
| 10 | **Performance / offline** : `@import` Google Fonts bloquant alors qu'Inter est déjà vendorisé ; Chart.js chargé depuis un CDN dans un produit qui revendique l'offline-first | `design-system.css`, `admin_dashboard/dashboard.html` |

## 3. Consolidation livrée (passe 2)

- **Une seule feuille de style** : `static/css/app.css` remplace
  `design-system.css` + `ui-v2.css`. Ordre unique et documenté (jetons → base →
  composants → finition v3). Les doublons qui causaient les incohérences ont été
  supprimés : second `:root`, `.card` défini quatre fois, `.btn` / `.btn-primary`
  dupliqués, `.ssi-container` avec deux jeux de padding, fil d'Ariane écrit pour
  un fond sombre, blocs `@media` mal fermés.
- **Un seul thème** : `static/css/theme.css` remplace `dark-theme.css` et
  `auto-theme.css`. La classe `dark-mode` vit sur `<html>`, est posée par un
  script en `<head>` (aucun flash clair/sombre) et remappe à la fois les jetons
  `--ui-*` et les anciens jetons (`--primary-*`, `--neutral-*`…), donc les
  composants historiques suivent sans réécriture. Les surfaces Bootstrap
  (`bg-white`, `dropdown-menu`, `table`, `modal`, `page-link`…) sont couvertes.
- **Jetons réparés** : `--success-200/600`, `--warning-200/600`,
  `--error-200/600`, `--danger-400`, `--primary-50`, `--info-200/600`
  étaient utilisés sans être déclarés (dégradés d'icônes invalides, icônes
  d'erreur incolores). `.hero-title`, `.stat-value` et `.dashboard-title`
  gardaient un `-webkit-text-fill-color: transparent` hérité qui rendait les
  titres invisibles : neutralisé.
- **Styles inline supprimés** : les blocs `<style>` de `login`, `register`,
  `otp`, `verify_otp`, `holder_dashboard`, `respond_presentation_request` et des
  quatre composants (`ssi_credential_card`, `ssi_terminal_logs`, `ssi_zkp_badge`,
  `ssi_offline_indicator`) sont centralisés en section 15 de `app.css`, exprimés
  en jetons. `verify_otp` réutilise désormais la coque commune au lieu de
  recharger Bootstrap et Google Fonts depuis un CDN.
- **Finition visuelle v3** : fond ambiant discret, barre de navigation affinée
  (pilule active, recherche intégrée), boutons et cartes homogènes, cartes de
  statistiques à liseré, tableaux à en-têtes capitales, formulaires flottants
  corrigés, page d'accueil (hero, bandeau standards, piliers, parcours, bloc
  sécurité, CTA), pages système 403/404/500 sur un composant `error-page`,
  pied de page à filet dégradé, respect de `prefers-reduced-motion`.
- **Palette conservée** : bleu `#003178`, teal `#14696d`, Manrope / Inter /
  JetBrains Mono.

## 4. Feuille de route restante

### P1 — Composants et densité

1. **Bibliothèque de composants manquants** : onglets, pagination, fil d'étapes,
   `modal` de confirmation destructive, `tooltip` normalisé.
2. **Tableaux de données** : tri, densité compacte, actions groupées.
3. **Formulaires** : erreurs inline sous le champ, résumé d'erreurs en tête.
4. **États vides** : uniformiser les ~90 templates où le HTML est encore dupliqué
   (des `style="font-size: …; color: …"` subsistent pour de la mise en page).

### P2 — Finition produit

5. **Auto-héberger les polices** : supprimer les `@import` Google Fonts restants
   (les fichiers Inter sont déjà dans `static/vendor/fonts/`).
6. **Thématiser Chart.js** dans le dashboard admin (couleurs encore en dur).
7. **Micro-copie** : vouvoiement, libellés « verbe + objet », messages d'erreur.

### P3 — Accessibilité et mesure

8. Audit contraste AA, navigation clavier complète, `aria-live` sur les résultats
   HTMX, focus piégé dans les modales.
9. Contrôle automatique (`axe` ou Lighthouse) dans la CI.

---

## 5. Vérifications effectuées

- `python manage.py check` : aucune anomalie.
- `python manage.py test tests` : **128 tests, OK**.
- Serveur de développement : `/` (200), `/accounts/login/` (200),
  `/accounts/register/` (200), `app.css` (200), `theme.css` (200).
- Contrôle visuel : accueil (clair et sombre), connexion, dashboard authentifié.
- **Non vérifié** : parcours OTP complets, rendu sur appareil mobile physique,
  écrans métier autres que le dashboard holder.
