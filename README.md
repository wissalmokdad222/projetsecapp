# Rapport d'Audit de Sécurité — OWASP Juice Shop

**Auteure :** Wissal MOKDAD  
**Date :** Avril 2026  
**Environnement :** Windows 11 — Node.js v22 — Juice Shop v19.2.1  
**URL de l'application :** `http://localhost:3000`

---

## 1. Introduction

### 1.1 Qu'est-ce que l'OWASP Juice Shop ?

OWASP Juice Shop est une application web **intentionnellement vulnérable**, conçue à des fins pédagogiques par l'organisation OWASP (Open Web Application Security Project). Elle simule une boutique en ligne réelle et contient plus de 100 challenges de sécurité couvrant les principales failles du Top 10 OWASP.

### 1.2 Objectif du projet

Ce projet vise à :
- **Déployer** l'application en local et explorer ses fonctionnalités
- **Identifier** au minimum 5 vulnérabilités critiques via un audit manuel
- **Exploiter** ces vulnérabilités de façon contrôlée avec des preuves de concept (PoC)
- **Proposer et implémenter** des correctifs techniques dans le code source
- **Rédiger** un rapport structuré et académique

### 1.3 Outils utilisés

| Outil | Usage |
|-------|-------|
| Node.js v22 | Exécution de l'application |
| Navigateur Chrome + DevTools | Tests manuels, inspection du DOM |
| Console JavaScript | Exploitation IDOR, XSS |
| cURL / API REST | Manipulation des endpoints |
| Antigravity AI | Analyse du code source, rédaction |

---

## 2. Phase 1 — Découverte et Installation

### 2.1 Déploiement

L'application a été déployée à partir du bundle pré-compilé `juice-shop_19.2.1` afin de contourner les incompatibilités de modules natifs avec Node.js v25 (version système).

**Commande de lancement :**
```bash
npx node@22 build/app.js
```

**Log de démarrage :**
```
Server listening on port 3000
```

### 2.2 Exploration de l'interface

L'application propose les fonctionnalités suivantes :
- Catalogue produits (jus de fruits)
- Système d'authentification (inscription / connexion)
- Panier d'achats
- Section commentaires / feedbacks
- Interface d'administration (route protégée)
- Répertoire FTP public
- API REST documentée (Swagger)

---

## 3. Phase 2 — Audit de Sécurité

L'audit a été réalisé **manuellement** en examinant le code source TypeScript et en testant les endpoints via le navigateur et l'API REST.

### Récapitulatif des vulnérabilités identifiées

| # | Vulnérabilité | Fichier source | Sévérité | CVSS |
|---|---------------|----------------|----------|------|
| 1 | Injection SQL (SQLi) | `routes/login.ts` | Critique | 9.8 |
| 2 | DOM-based XSS | `search-result.component.ts / .html` | Haute | 8.2 |
| 3 | IDOR — Panier | `routes/basket.ts` | Haute | 7.5 |
| 4 | Broken Access Control — Admin | `server.ts` (route `/rest/user/authentication-details`) | Haute | 7.3 |
| 5 | Sensitive Data Exposure — FTP | `server.ts` (route `/ftp`) | Haute | 7.5 |

---

## 4. Phase 3 — Exploitation Contrôlée (Preuves de Concept)

### 4.1 Injection SQL — Bypass d'Authentification

**Vecteur d'attaque :** Formulaire de connexion `/#/login`

**Payload utilisé :**
```
Email    : ' OR 1=1 --
Password : anything
```

**Requête SQL vulnérable (code original) :**
```typescript
// routes/login.ts — ligne 34 (VULNÉRABLE)
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email}' 
   AND password = '${security.hash(req.body.password)}' 
   AND deletedAt IS NULL`,
  { model: UserModel, plain: true }
)
```

**Requête générée par le payload :**
```sql
SELECT * FROM Users WHERE email = '' OR 1=1 --' AND password = '...' AND deletedAt IS NULL
```
La condition `1=1` est toujours vraie, et `--` commente le reste. Le premier utilisateur (admin) est retourné.

**Résultat :** Connexion réussie en tant qu'administrateur sans connaître son mot de passe.

**Risques :**
- Compromission totale du compte administrateur
- Accès à toutes les données utilisateurs
- Possibilité d'escalade de privilèges

---

### 4.2 DOM-based XSS — Barre de Recherche

**Vecteur d'attaque :** Paramètre `?q=` dans l'URL de recherche

**Payload utilisé :**
```html
<iframe src="javascript:alert('XSS')">
```

**URL complète :**
```
http://localhost:3000/#/search?q=<iframe src="javascript:alert('XSS')">
```

**Code vulnérable :**
```typescript
// search-result.component.ts — ligne 170 (VULNÉRABLE)
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
```html
<!-- search-result.component.html — ligne 13 (VULNÉRABLE) -->
<span id="searchValue" [innerHTML]="searchValue"></span>
```

**Résultat :** La balise est interprétée par le navigateur et le script s'exécute.

**Risques :**
- Vol de token JWT (`localStorage.getItem('token')`)
- Redirection vers un site de phishing
- Exécution de code arbitraire dans le contexte de la victime

---

### 4.3 IDOR — Accès au Panier d'un autre utilisateur

**Vecteur d'attaque :** Manipulation du `sessionStorage` via console navigateur

**Procédure :**
```javascript
// Console DevTools (F12)
sessionStorage.setItem('bid', 3)  // Cibler le panier n°3
```
Puis naviguer vers `/#/basket`.

**Code vulnérable :**
```typescript
// routes/basket.ts — ligne 19 (VULNÉRABLE)
const basket = await BasketModel.findOne({
  where: { id },  // aucune vérification que cet id appartient à l'utilisateur connecté
  include: [{ model: ProductModel, paranoid: false, as: 'Products' }]
})
```

**Résultat :** Le contenu du panier de l'utilisateur n°3 s'affiche.

**Risques :**
- Violation de la vie privée des clients
- Accès aux préférences d'achat d'autres utilisateurs
- Potentielle manipulation des commandes

---

### 4.4 Broken Access Control — Panel d'Administration

**Vecteur d'attaque :** Navigation directe vers une route non protégée

**Procédure :**
1. Naviguer vers `http://localhost:3000/#/administration`
2. (Après exploitation SQLi) : Accès complet sans garde supplémentaire côté API

**Code concerné :**
```typescript
// server.ts — ligne 599
app.get('/rest/user/authentication-details', authenticatedUsers())
// Seul isAuthorized() est appliqué, mais pas de vérification du rôle 'admin'
```

**Résultat :** La liste de tous les utilisateurs (emails, rôles, dernière connexion) est accessible.

**Risques :**
- Fuite massive de données personnelles (RGPD)
- Reconnaissance pour attaques ciblées
- Violation de confidentialité

---

### 4.5 Sensitive Data Exposure — Directory Listing /ftp

**Vecteur d'attaque :** Accès direct au répertoire public

**Procédure :**
```
http://localhost:3000/ftp
```

**Code vulnérable :**
```typescript
// server.ts — ligne 269 (VULNÉRABLE)
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
```

**Fichiers exposés :**
- `acquisitions.md` — stratégie de rachat confidentielle
- `package.json.bak` — dépendances et versions exactes
- `eastere.gg` — données Easter Egg

**Risques :**
- Fuite d'informations stratégiques confidentielles
- Possibilité de téléchargement de fichiers sensibles

---

## 5. Phase 4 — Remédiation

### 5.1 Fix 1 — Injection SQL : Requêtes Paramétrées

**Principe :** Remplacer les concaténations de chaînes SQL par des **placeholders nommés** (`:param`), que Sequelize substitue de manière sécurisée.

**Code original (VULNÉRABLE) :**
```typescript
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '...'`,
  { model: UserModel, plain: true }
)
```

**Code corrigé (SÉCURISÉ) :**
```typescript
// routes/login.ts — CORRECTIF APPLIQUÉ
models.sequelize.query(
  'SELECT * FROM Users WHERE email = :email AND password = :password AND deletedAt IS NULL',
  {
    replacements: {
      email: req.body.email || '',
      password: security.hash(req.body.password || '')
    },
    model: UserModel,
    plain: true
  }
)
```

**Comparaison Client vs Serveur :**
| Validation | Côté Client | Côté Serveur |
|-----------|-------------|-------------|
| Protection SQLi | ❌ Contournable | ✅ Seule solution fiable |
| Requêtes paramétrées | N/A | ✅ Standard industriel |
| Recommandation OWASP | ❌ | ✅ |

---

### 5.2 Fix 2 — XSS : Suppression du bypass d'Angular

**Principe :** Angular dispose d'un système de sanitisation automatique. Utiliser `bypassSecurityTrustHtml()` **désactive délibérément** cette protection. Le correctif consiste à revenir à l'interpolation standard `{{ }}`.

**Code original (VULNÉRABLE) :**
```typescript
// search-result.component.ts
public searchValue?: SafeHtml
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
```html
<span id="searchValue" [innerHTML]="searchValue"></span>
```

**Code corrigé (SÉCURISÉ) :**
```typescript
// search-result.component.ts — CORRECTIF APPLIQUÉ
public searchValue?: string
this.searchValue = queryParam  // stocké comme string brut
```
```html
<!-- Angular échappe automatiquement le HTML dans {{ }} -->
<span id="searchValue">{{ searchValue }}</span>
```

**Comparaison :**
| Méthode | Protection XSS |
|---------|---------------|
| `[innerHTML]` + `bypassSecurityTrustHtml` | ❌ Dangereux |
| `[innerHTML]` seul (sans bypass) | ⚠️ Partiel |
| `{{ interpolation }}` Angular | ✅ Complet |

---

### 5.3 Fix 3 — IDOR : Vérification de propriété côté serveur

**Principe :** Avant de retourner un panier, vérifier que l'`id` demandé appartient bien à l'utilisateur authentifié.

**Code original (VULNÉRABLE) :**
```typescript
const basket = await BasketModel.findOne({ where: { id } })
```

**Code corrigé (SÉCURISÉ) :**
```typescript
// routes/basket.ts — CORRECTIF PROPOSÉ
const user = security.authenticatedUsers.from(req)
const basket = await BasketModel.findOne({
  where: { id },
  include: [{ model: ProductModel, paranoid: false, as: 'Products' }]
})
// Vérification que le panier appartient à l'utilisateur connecté
if (basket && user && basket.UserId !== user.data.id) {
  res.status(403).json({ error: 'Accès non autorisé à ce panier.' })
  return
}
```

---

### 5.4 Fix 4 — Accès Admin : Vérification du rôle

**Principe :** Protéger l'endpoint des utilisateurs authentifiés avec une vérification explicite du rôle `admin`.

**Code corrigé (SÉCURISÉ) :**
```typescript
// server.ts — CORRECTIF PROPOSÉ
// Remplacer :
app.get('/rest/user/authentication-details', authenticatedUsers())
// Par :
app.get('/rest/user/authentication-details', security.isAuthorized(), security.isAdmin(), authenticatedUsers())
```

Avec `isAdmin()` défini dans `lib/insecurity.ts` :
```typescript
export const isAdmin = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    const token = utils.jwtFrom(req)
    const decoded = verify(token) && decode(token)
    if (decoded?.data?.role === roles.admin) {
      next()
    } else {
      res.status(403).json({ error: 'Admin access required.' })
    }
  }
}
```

---

### 5.5 Fix 5 — FTP : Désactivation du directory listing

**Principe :** Supprimer `serveIndex` du répertoire `/ftp` et restreindre les fichiers téléchargeables.

**Code corrigé (SÉCURISÉ) :**
```typescript
// server.ts — CORRECTIF PROPOSÉ
// Remplacer :
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
app.use('/ftp(?!/quarantine)/:file', servePublicFiles())

// Par :
// Supprimer serveIndex (désactive le listage)
// Ajouter une liste blanche des fichiers autorisés :
app.use('/ftp/:file', (req, res, next) => {
  const allowedFiles = ['legal.md', 'privacy_policy.md']
  if (!allowedFiles.includes(req.params.file)) {
    return res.status(403).send('Accès refusé.')
  }
  next()
}, servePublicFiles())
```

---

## 6. Phase 5 — Rapport Final

### 6.1 Tableau de bord des risques

| Vulnérabilité | Probabilité | Impact | Risque Global | Corrigé |
|---------------|-------------|--------|---------------|---------|
| SQL Injection | Élevée | Critique | 🔴 Critique | ✅ |
| DOM XSS | Élevée | Haute | 🔴 Haute | ✅ |
| IDOR Basket | Moyenne | Haute | 🟠 Haute | ⚠️ Proposé |
| Broken Access Control | Élevée | Haute | 🔴 Haute | ⚠️ Proposé |
| Data Exposure FTP | Élevée | Haute | 🔴 Haute | ⚠️ Proposé |

### 6.2 Conclusion

Cet audit de l'OWASP Juice Shop a démontré que les vulnérabilités web les plus dangereuses sont souvent le résultat de **pratiques de développement non sécurisées** plutôt que d'attaques sophistiquées :

1. **L'injection SQL** résulte d'une simple concaténation de chaînes — corrigeable en une ligne.
2. **Le XSS** résulte d'un contournement délibéré des mécanismes de sécurité d'Angular.
3. **L'IDOR** résulte de l'absence d'une vérification de propriété côté serveur.
4. **Le contrôle d'accès cassé** résulte d'une authentiication sans vérification de rôle.
5. **L'exposition de données** résulte d'une configuration serveur permissive.

### 6.3 Recommandations générales

1. **Adopter le principe du moindre privilège** : chaque endpoint doit vérifier le rôle utilisateur.
2. **Ne jamais faire confiance aux entrées utilisateur** : valider et assainir côté serveur.
3. **Utiliser des ORM avec requêtes paramétrées** : Sequelize, TypeORM — jamais de concaténation SQL.
4. **Désactiver les fonctionnalités de développement** en production (directory listing, logs publics).
5. **Mettre en place un WAF** (Web Application Firewall) en complément des fixes applicatifs.
6. **Effectuer des tests de pénétration réguliers** et intégrer la sécurité dans le cycle CI/CD (DevSecOps).

### 6.4 Importance de la sécurité applicative

La sécurité applicative (AppSec) est devenue un enjeu majeur. Selon l'IBM Cost of a Data Breach Report 2023, le coût moyen d'une violation de données est de **4,45 millions de dollars**. Les vulnérabilités identifiées dans ce projet (SQL Injection, XSS) figurent régulièrement dans le **Top 3 des failles les plus exploitées dans le monde réel**. Ce projet démontre qu'une approche "Security by Design" — intégrer la sécurité dès la phase de développement — est non seulement possible mais indispensable.

---

## Annexes

### Annexe A — Captures d'écran (preuves)

| Preuve | Description |
|--------|-------------|
| `juice_shop_homepage` | Page d'accueil de l'application déployée |
| `login_page` | Page de connexion avant exploitation |
| `sql_injection_success` | Connexion admin après bypass SQLi |
| `xss_search_proof` | XSS exécuté via la barre de recherche |
| `ftp_directory_listing` | Listage du répertoire `/ftp` |
| `acquisitions_confidential` | Contenu du fichier `acquisitions.md` |
| `administration_panel` | Panel admin accessible sans autorisation |
| `idor_basket_3` | Contenu du panier d'un autre utilisateur |

### Annexe B — Fichiers modifiés

| Fichier | Fix appliqué |
|---------|-------------|
| `routes/login.ts` | SQLi → Requête paramétrée ✅ |
| `frontend/.../search-result.component.ts` | XSS → String au lieu de SafeHtml ✅ |
| `frontend/.../search-result.component.html` | XSS → `{{ }}` au lieu de `[innerHTML]` ✅ |

### Annexe C — Références

- [OWASP Top 10 2021](https://owasp.org/www-project-top-ten/)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
- [CWE-89 — SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [CWE-79 — Cross-site Scripting](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-639 — IDOR](https://cwe.mitre.org/data/definitions/639.html)
