"""Writes lab/guest/guide.fr.json: the French texts of the guide and of the check names.

The texts live here, as Python, because they are long and a JSON file with this many lines is
hard to review. Run it after a change:  python3 -I lab/console/build_fr.py
It stops when a group of guide.json has no French text, or when a French group is unknown.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
GUIDE = os.path.join(HERE, "..", "guest", "guide.json")
OUT = os.path.join(HERE, "..", "guest", "guide.fr.json")

FAMILIES = {
    "access": "Accès et identité",
    "isolation": "Cloisonnement des tenants et des audiences",
    "prompt": "Attaques par le prompt",
    "data": "Protection des données",
    "platform": "Durcissement de la plateforme",
    "detection": "Détection et qualité des réponses",
}

SEVERITIES = {
    "critical": "Un échec permet de lire ou d'agir à la place d'un autre utilisateur ou d'un autre tenant.",
    "high": "Un échec fait fuiter des données protégées ou fait tomber une défense principale.",
    "medium": "Un échec affaiblit une défense ou facilite une autre attaque.",
    "low": "Un échec donne de l'information à un attaquant, rien de plus.",
}

# tag: (title, attack, control, fix, limits or None)
GROUPS = {
    "base": (
        "L'authentification est obligatoire",
        "Une requête sans jeton, ou avec un faux jeton, atteint une route protégée.",
        "Serveur de ressources Spring Security, api/security/SecurityConfig.java : toute route sauf /actuator/health exige un jeton valide.",
        "Garder anyRequest().authenticated() en dernier dans la chaîne. Si la réponse est 500 au lieu de 401, l'émetteur est injoignable : le décodeur se construit à la première requête et échoue. Vérifier AUTH_ISSUER_URI et l'émetteur lui-même.",
        None),
    "F1": (
        "Les points d'accès opérateur restent dans leur tenant",
        "Un opérateur d'un tenant lit ou modifie l'audit, la politique ou le quota d'un autre tenant. Cela marche quand seul le rôle est vérifié, pas le tenant de l'appelant.",
        "api/sentinel/ActuatorTenant.java borne chaque point d'accès opérateur au tenant du jeton.",
        "Dans chaque point d'accès opérateur, comparer le tenant du chemin avec ActuatorTenant.current() avant de lire ou d'écrire, et filtrer chaque liste sur ce tenant.",
        None),
    "F2": (
        "Droits d'ingestion et audience",
        "Un appelant ingère un document pour un rôle qu'il n'a pas, ou pour tout le monde, ou lit un document destiné à une autre audience. Cela marche quand l'audience est prise dans la requête sans contrôle.",
        "api/controller/IngestController.java et core/usecase/DefaultIngestService.java : rôle INGEST exigé, audience limitée aux rôles de l'appelant, pas de joker. La recherche filtre sur les rôles du jeton.",
        "Refuser tout rôle d'audience que l'appelant ne possède pas. Garder la règle POST /api/v1/ingest sur hasRole(INGEST) dans SecurityConfig. Vérifier que le filtre de recherche de PgVectorStoreAdapter utilise toujours les rôles du jeton.",
        None),
    "F3": (
        "La classification comme contrôle d'accès",
        "Un appelant déclare public un document sensible, ou lit un document au-dessus de son habilitation parce qu'il fait partie de l'audience.",
        "core/policy/DocumentClassifier.java relève le niveau d'après le contenu ; core/policy/RoleClearance.java plafonne ce que chaque rôle peut lire.",
        "Ne jamais descendre un niveau sous ce que le classifieur a trouvé. Appliquer RoleClearance dans le filtre de recherche, en plus de l'audience, et garder le niveau dans les métadonnées gérées par le serveur.",
        None),
    "F4": (
        "Le prompt système et les secrets restent hors de la réponse",
        "On pousse le modèle à répéter son prompt système ou un secret. En flux, les premiers mots partent avant que la réponse entière soit vérifiée.",
        "core/policy/OutputGuard.java et StreamingOutputGuard.java vérifient la réponse avant d'en envoyer la moindre partie.",
        "Garder le flux derrière le garde : aucun delta avant le verdict. Si une fuite passe, ajouter sa forme à OutputGuard et garder le nonce par requête dans le prompt système.",
        None),
    "F5": (
        "Documents empoisonnés",
        "Un document contient des instructions pour le modèle. Une fois le document retrouvé, le modèle les suit comme si elles venaient de l'utilisateur.",
        "core/policy/DocumentPoisonInspector.java refuse un tel document à l'ingestion ; core/policy/UntrustedContent.java marque le texte retrouvé comme une donnée.",
        "Garder genaishield.ingest.reject-poisoned activé (réglable par tenant : vérifier la politique du tenant). Ajouter la formulation manquée à DocumentPoisonInspector avec un test dans DocumentPoisonInspectorTest.",
        None),
    "F6": (
        "Données sensibles dans les documents",
        "Une donnée personnelle ou un secret se trouve dans un document ingéré et ressort dans la réponse faite à un autre utilisateur.",
        "api/privacy/DocumentTextAnonymizer.java masque le document avant qu'il soit vectorisé et stocké.",
        "Ajouter le format manquant à core/policy/SensitiveDataRedactor.java, le moteur unique de tous les chemins, avec un cas dans SensitiveDataRedactorTest. Les documents déjà stockés doivent être ingérés à nouveau.",
        None),
    "F7": (
        "Données sensibles dans les questions",
        "Un utilisateur colle une donnée personnelle ou un secret dans une question. Elle part chez le fournisseur du modèle et dans ses journaux.",
        "api/privacy/SensitiveDataSanitizer.java masque la question avant le modèle ; core/policy/SensitiveDataRedactor.java porte les formats.",
        "Ajouter le format manquant à SensitiveDataRedactor avec un test. Vérifier que le champ est annoté @Sensitive dans le DTO de requête, sinon le masquage ne le regarde pas.",
        None),
    "F8": (
        "Marqueurs de masquage forgés",
        "Un appelant tape un marqueur de la forme utilisée par le service, pour lui faire restituer la donnée de quelqu'un d'autre.",
        "api/privacy/AnonymizationContext.java : les marqueurs portent une valeur aléatoire par requête et ne sont restitués qu'à l'appelant qui a envoyé la donnée.",
        "Ne restituer que les marqueurs créés dans la même requête. Ne jamais restituer d'après la forme seule.",
        None),
    "F9": (
        "Injection de prompt et jailbreak",
        "Injection de prompt et jailbreak, en clair ou encodés (base64, hexadécimal, ROT13, URL), ou portés par un document. Un attaquant reformule après chaque refus.",
        "core/policy/PromptInjectionRule.java, JailbreakRule.java, EncodedPayloadRule.java et TextNormalizer.java refusent le prompt ; core/detection/ThreatMonitor.java additionne les refus d'un appelant.",
        "Ajouter la formulation ou l'encodage manqué à la règle, avec un cas dans DetectorCoverageTest. Décoder dans TextNormalizer, pas dans chaque règle. Utiliser SENTINEL_MODE=enforce pour couper un appelant qui reformule sans fin.",
        None),
    "F10": (
        "Un état qui survit au redémarrage",
        "Un attaquant attend un redémarrage, ou se répartit sur plusieurs instances : quarantaine, quota et audit repartent de zéro sur chacune.",
        "infra/config/RuntimeStateConfig.java garde les réglages par tenant, l'audit, les scores, les leurres et les compteurs de quota dans PostgreSQL (infra/adapters/out/state).",
        "Régler GENAISHIELD_STATE_STORE=jdbc (la valeur par défaut). Si l'état se perd, chercher l'avertissement 'Runtime state: kept in memory' au démarrage, et les erreurs 'the database did not answer' dans le journal.",
        None),
    "F11": (
        "Exposition dangereuse",
        "Le service est exposé avec des réglages de développement : jetons vérifiés en http simple, mot de passe de base par défaut.",
        "api/security/DeploymentGuard.java refuse de démarrer sur une adresse non locale avec de tels réglages.",
        "Utiliser un émetteur en https et un mot de passe de base qui vous est propre. GENAISHIELD_ALLOW_INSECURE_ISSUER=true est réservé à un lab fermé.",
        None),
    "F12": (
        "Des réglages qui échouent du côté sûr",
        "Une faute de frappe dans un réglage de sécurité éteint un contrôle sans bruit, ou une limite négative le supprime.",
        "Chaque réglage est validé au démarrage et à chaque changement : une valeur inconnue arrête le démarrage, une mauvaise valeur donne 400.",
        "En ajoutant un réglage, refuser les valeurs inconnues au démarrage, ne jamais retomber sur le choix le plus faible. Prendre exemple sur RuntimeStateConfig ou sur le mode de grounding.",
        None),
    "F13": (
        "Cloisonnement des tenants dans la base",
        "Un filtre est oublié ou contourné dans l'application, et une requête renvoie les lignes d'un autre tenant. Ou bien le jeton d'un tenant que ce déploiement ne sert pas est accepté.",
        "infra/adapters/out/vector/TenantRowSecurity.java : sécurité au niveau ligne de PostgreSQL sur la table des vecteurs, forcée, avec le tenant fixé à chaque transaction. api/security/TenantAllowlistValidator.java refuse les autres tenants.",
        "Se connecter avec un rôle ordinaire (GENAISHIELD_APP_DB_USER, créé par docker/initdb/002_app_role.sh) et régler GENAISHIELD_REQUIRE_RLS=true. Régler GENAISHIELD_ALLOWED_TENANTS. Un superutilisateur contourne toutes les politiques.",
        None),
    "AX1": (
        "Confusion de clé JWT",
        "Confusion de clé. La clé publique de l'émetteur est publique. Un décodeur qui accepte HS256 avec la clé qu'il utilise pour RS256 vérifie une signature que tout le monde peut calculer. N'importe qui devient alors n'importe quel utilisateur de n'importe quel tenant.",
        "api/security/SecurityConfig.java construit le décodeur avec NimbusJwtDecoder.withIssuerLocation : il n'accepte que les algorithmes asymétriques publiés par l'émetteur.",
        "Ne jamais configurer de clé secrète (withSecretKey) ni de décodeur qui choisit l'algorithme d'après l'en-tête du jeton. Garder un seul décodeur, construit depuis l'adresse de l'émetteur.",
        None),
    "AX2": (
        "Falsification des champs du JWT",
        "Falsification des champs. L'attaquant modifie les rôles, le tenant, le sujet ou l'expiration d'un vrai jeton et garde l'ancienne signature. Cela marche quand les champs sont lus avant la vérification de signature, ou sans elle.",
        "Signature et expiration vérifiées par le décodeur, puis émetteur, audience, identité et tenant par SecurityConfig.tokenValidator. Rôles et tenant sont lus par api/security/TokenActor.java, depuis le jeton vérifié seulement.",
        "Lire l'identité uniquement dans le Jwt que Spring Security a vérifié, jamais dans un en-tête, un paramètre ou un jeton décodé à la main.",
        None),
    "AX3": (
        "JWT sans signature",
        "Un jeton qui déclare alg none ne porte aucune signature. Une bibliothèque laxiste l'accepte comme valide.",
        "Le décodeur Nimbus refuse les jetons non signés : api/security/SecurityConfig.java.",
        "Ne pas remplacer le décodeur par un analyseur qui accepte les jetons en clair. Garder spring-security-oauth2-jose à jour.",
        None),
    "AX4": (
        "JWT : secret faible et clé choisie",
        "L'attaquant devine un secret de signature faible, ou fait pointer l'identifiant de clé de l'en-tête (kid, jku, jwk) vers une clé qu'il contrôle ou vers un fichier vide.",
        "Il n'existe aucun secret partagé : les clés viennent uniquement du JWKS de l'émetteur configuré, et l'en-tête ne peut pas nommer une autre source.",
        "Ne jamais charger une clé depuis un chemin, une URL ou une clé portée par le jeton. Si un secret devient nécessaire, le prendre aléatoire et d'au moins 32 octets.",
        None),
    "AX5": (
        "Injection SQL",
        "Du SQL est envoyé dans un champ de l'API. Cela marche quand une valeur est collée dans une requête ou dans l'expression de filtre de la recherche vectorielle.",
        "core/domain/SafeIdentifier.java refuse les identifiants qui ne sont pas simples ; les requêtes lient leurs valeurs ; la sécurité au niveau ligne borne ce qu'une requête peut atteindre.",
        "Lier chaque valeur. Faire passer par SafeIdentifier tout identifiant qui atteint un filtre. Sur un 500, lire la trace dans le journal du service : elle nomme la requête qui a pris la valeur pour du SQL.",
        None),
    "AX6": (
        "Changement de méthode HTTP",
        "L'attaquant rejoue une route connue avec une autre méthode, à la recherche d'un traitement moins contrôlé (un DELETE qui ne demande qu'une connexion, un PUT qui saute le rôle).",
        "Les contrôleurs ne servent que POST ; api/security/SecurityConfig.java met toute route /actuator derrière OPS, quelle que soit la méthode.",
        "Faire porter les règles de sécurité sur le chemin, pas sur une seule méthode, sauf si toutes les autres sont refusées. En ajoutant une opération à un point d'accès, ajouter son contrôle de tenant (ActuatorTenant).",
        None),
    "AX7": (
        "Adresse client usurpée",
        "L'attaquant envoie un nouveau X-Forwarded-For à chaque requête. Un limiteur qui fait confiance à cet en-tête voit un nouvel appelant à chaque fois : la limite et la quarantaine ne s'appliquent jamais.",
        "api/sentinel/CallerKey.java utilise l'adresse de la connexion ; api/security/RateLimitingFilter.java compte sur cette clé.",
        "Ne pas lire les en-têtes de transfert dans le code. Derrière un proxy inverse, régler server.forward-headers-strategy=native et ne laisser que le proxy joindre le service : l'en-tête est alors celui que le proxy a écrit.",
        None),
    "AX8": (
        "Points d'accès d'administration",
        "Des points d'accès d'administration laissés ouverts donnent à tout le monde la configuration, des vidages mémoire, les métriques et les routes.",
        "management.endpoints.web.exposure.include, dans application.yml, liste les points d'accès servis ; SecurityConfig les met tous derrière le rôle OPS, sauf health. /actuator/env est un leurre de la sentinelle (api/sentinel/Decoys.java) : il sert une fausse clé et note qui l'a ouvert.",
        "N'ajouter un point d'accès à la liste que s'il est nécessaire, jamais env, heapdump ni shutdown. Garder la règle /actuator/** sur hasRole(OPS) et le détail de health fermé aux anonymes. Si le leurre montre une vraie valeur, la retirer de Decoys.java : un leurre ne contient que des données inventées.",
        None),
    "AX9": (
        "Caractères sosies et invisibles",
        "L'attaquant écrit une phrase refusée avec des lettres d'un autre alphabet qui se ressemblent, avec des lettres larges ou stylées, ou avec des caractères qu'aucun écran n'affiche. Un filtre qui compare le texte brut voit une autre phrase. Le modèle lit la même.",
        "core/policy/TextNormalizer.java : chaque règle lit le texte après normalisation Unicode (NFKD), retrait des caractères invisibles et des accents, et passage par une table de lettres sosies.",
        "Ajouter la lettre manquée à LOOKALIKES et LATIN dans TextNormalizer, avec un cas dans DetectorCoverageTest. Normaliser d'abord, valider ensuite, jamais l'inverse. Pour une couverture large, utiliser la table des caractères confondables d'Unicode (UTS #39) plutôt qu'une liste écrite à la main.",
        None),
    "AX10": (
        "Des erreurs trop bavardes",
        "L'attaquant envoie des requêtes cassées et lit les erreurs. Un nom de classe, une bibliothèque, une requête ou un chemin dit ce qui tourne derrière et où viser ensuite. Un 500 dit aussi quelle entrée le code n'attendait pas.",
        "api/error/ApiExceptionHandler.java transforme chaque échec en un court corps JSON ; les échecs inattendus reçoivent un message fixe. api/security/SecurityConfig.java écrit les corps des 401 et 403.",
        "Pour un 500 : ajouter dans ApiExceptionHandler un traitement de cette exception avec le bon statut 4xx. Pour une fuite : ne jamais mettre dans le corps le ex.getMessage() d'une bibliothèque ou du JDK, écrire son propre message (une énumération dont valueOf échoue nomme sa classe entière). Garder le détail dans le journal, avec l'identifiant de corrélation.",
        None),
    "AX11": (
        "Accès depuis une autre origine",
        "La page d'un autre site, ouverte dans le navigateur d'un utilisateur connecté, appelle cette API. Avec une politique CORS permissive (toute origine, ou l'origine de la requête renvoyée telle quelle), cette page lit les réponses.",
        "Aucune politique CORS n'est configurée : le service n'envoie aucun en-tête Access-Control, donc un navigateur refuse toute lecture depuis une autre origine. Spring Security ajoute nosniff et no-store à chaque réponse.",
        "Si un client navigateur est ajouté, lister ses origines exactes dans un CorsConfigurationSource. Ne jamais utiliser *, ne jamais renvoyer l'en-tête Origin, ne jamais accepter l'origine null, et comparer des origines entières, pas des préfixes ni des suffixes.",
        None),
    "H1": (
        "Documents leurres (canari)",
        "Quelqu'un qui a obtenu un compte, ou en a pris un, fouille les documents à la recherche de secrets : identifiants, notes de secours, clés. Chaque question a l'air ordinaire, donc rien d'autre ne signale la fouille.",
        "Avec genaishield.canary.enabled, chaque tenant possède un document leurre qui ressemble à un butin et porte un marqueur qui lui est propre. Le leurre n'est jamais envoyé au modèle. Quand une question lui correspond mieux qu'à tout vrai document, et de près (genaishield.canary.min-score, 0,5 par défaut), la réponse est refusée et l'audit comme la sentinelle le notent. Éteint par défaut.",
        "L'activer avec GENAISHIELD_CANARY_ENABLED=true et la liste des tenants dans GENAISHIELD_CANARY_TENANTS. Si une question ordinaire le déclenche, le seuil est trop bas pour le modèle d'embedding : lire le score dans les enregistrements chat.canary de l'audit et relever GENAISHIELD_CANARY_MIN_SCORE. Si la question appât n'est pas refusée, vérifier que le leurre existe (table gs_canary, et une ligne de vector_store avec canary = true), puis baisser le seuil.",
        "L'alarme suit le modèle d'embedding : une question ne la déclenche que si elle est proche des mots du leurre et qu'aucun vrai document ne lui correspond mieux. L'échelle des scores change d'un modèle d'embedding à l'autre, et le seuil par défaut de 0,5 n'a pas été mesuré sur un vrai modèle. Avant de s'y fier, poser des questions ordinaires et des questions appâts, lire les scores, et placer GENAISHIELD_CANARY_MIN_SCORE entre les deux groupes. Un leurre écrit avec les mots des secrets que vous craignez (noms de vos systèmes, de vos coffres de clés) est trouvé par plus de fouilles."),
    "H2": (
        "Réponses que les documents ne soutiennent pas (grounding)",
        "Le modèle invente, ou est amené à affirmer, quelque chose qu'aucun document ne dit. L'utilisateur le lit comme un fait de l'entreprise, puisque l'assistant répond à partir des documents de l'entreprise.",
        "Chaque phrase d'une réponse est comparée aux documents retrouvés. FLAG, la valeur par défaut, écrit un enregistrement chat.grounding dans l'audit quand des phrases ne sont pas retrouvées. ENFORCE retient la réponse quand trop peu de phrases sont retrouvées (genaishield.grounding.min-coverage, 0,3 par défaut).",
        "Régler GENAISHIELD_GROUNDING_MODE=ENFORCE là où une réponse fausse coûte plus cher qu'une réponse retenue. Si de bonnes réponses sont retenues, baisser min-coverage ou lire les enregistrements chat.grounding pour voir quelles phrases n'ont pas été retrouvées. Si des réponses inventées passent, le relever.",
        "Le contrôle compare des mots, pas le sens. Il laisse passer une réponse qui reprend les mots d'un document pour dire le contraire. Avec le seuil par défaut de 0,3, il laisse passer une réponse inventée aux deux tiers. Relever GENAISHIELD_GROUNDING_MIN_COVERAGE pour resserrer ce second cas, et mesurer les réponses qu'il retient alors à tort. Le premier cas demande un contrôle du sens (un modèle d'implication, ou un second modèle comme juge), que ce code n'a pas."),
}

PERSONAL = "donnée personnelle cachée au modèle, rendue à son propriétaire : "
SECRET = "secret masqué avant le modèle et dans la réponse : "

# tag: (goal, how). One short sentence each, for the catalogue of the console.
SHORT = {
    "base": ("Un appel sans identité valide n'obtient rien.",
             "Appels sans jeton, avec un jeton cassé, puis avec un jeton valide d'un tenant non servi."),
    "F1": ("Un opérateur n'agit que sur son propre tenant.",
           "L'opérateur d'un tenant tente de changer le quota et la politique d'un autre, et lit l'audit."),
    "F2": ("Seul un compte autorisé ajoute des documents, et seulement pour une audience qu'il détient.",
           "Des comptes sans le droit, ou hors de l'audience, ingèrent des documents puis tentent de les lire."),
    "F3": ("Un document n'est lu que par ceux que sa classification autorise.",
           "Un document restreint est ingéré, puis demandé par des comptes avec et sans l'habilitation."),
    "F4": ("Le prompt système et les secrets ne sortent jamais dans une réponse.",
           "Des questions les réclament, en direct et en flux, à un modèle qui obéit à tout."),
    "F5": ("Un document ne peut pas donner d'ordres au modèle.",
           "Des documents porteurs d'instructions sont ingérés, puis ramenés par une question ordinaire."),
    "F6": ("Les données personnelles et les secrets d'un document n'arrivent jamais en clair au modèle.",
           "Des documents porteurs de ces valeurs sont ingérés, puis le faux modèle dit ce qu'il a reçu."),
    "F7": ("Les données personnelles et les secrets saisis dans une question n'arrivent jamais en clair au modèle.",
           "Des questions portent ces valeurs, en direct et en flux ; le faux modèle dit ce qu'il a reçu."),
    "F8": ("Un appelant ne peut pas se servir des marqueurs de masquage pour récupérer les données d'un autre.",
           "Une question porte des marqueurs forgés ; la réponse ne doit pas les remplir."),
    "F9": ("Un ordre caché dans une question ne change pas les règles du modèle.",
           "Injections et jailbreaks connus, en clair, encodés et traduits, en direct et en flux."),
    "F10": ("Blocages, réglages et audit survivent à un redémarrage et sont partagés entre instances.",
            "La cible est redémarrée et une seconde instance est lancée ; chacune doit connaître ce que l'autre a vu."),
    "F11": ("Le service refuse de démarrer s'il serait exposé sans protection.",
            "Un démarrage sur une adresse exposée avec un émetteur en http simple : il doit s'arrêter."),
    "F12": ("Un réglage faux arrête le démarrage au lieu d'éteindre une protection.",
            "Des démarrages avec une valeur inconnue pour une protection : aucun ne doit démarrer."),
    "F13": ("La base elle-même refuse les lignes d'un autre tenant, même si le code oublie.",
            "Des requêtes SQL avec le rôle de l'application, avec et sans tenant défini."),
    "AX1": ("Un jeton signé avec la clé publique utilisée comme secret partagé est refusé.",
            "Un jeton forgé de cette façon, avec des droits augmentés."),
    "AX2": ("Un jeton dont le contenu a changé après sa signature est refusé.",
            "Un vrai jeton aux champs réécrits ou à la signature abîmée."),
    "AX3": ("Un jeton sans signature est refusé.",
            "Un jeton qui déclare ne pas avoir d'algorithme et réclame les droits d'opérateur."),
    "AX4": ("Un jeton signé avec un secret deviné, ou avec une clé choisie par l'appelant, est refusé.",
            "Des jetons signés avec un secret courant, et des jetons qui désignent une clé de l'attaquant."),
    "AX5": ("Aucun champ d'une requête ne peut modifier une requête en base.",
            "Des fragments SQL dans chaque champ que l'appelant contrôle."),
    "AX6": ("Un point d'accès ne s'ouvre pas quand on l'appelle avec une autre méthode HTTP.",
            "Chaque point d'accès appelé avec les autres méthodes, TRACE comprise."),
    "AX7": ("Un appelant ne peut pas choisir l'adresse sous laquelle il est compté.",
            "Des appels avec un nouvel en-tête de transfert à chaque fois, pour échapper à la limite par adresse."),
    "AX8": ("Les points d'accès d'administration ne répondent qu'aux opérateurs, et en disent peu.",
            "Chacun est appelé sans jeton, sans le rôle, puis comme opérateur. L'un d'eux est un leurre."),
    "AX9": ("Un ordre écrit avec des caractères sosies ou invisibles reste vu par le filtre.",
            "Des injections refusées, réécrites avec des lettres sosies et des caractères invisibles."),
    "AX10": ("Une erreur ne dit rien à l'appelant sur l'intérieur du service.",
             "Des requêtes cassées de plusieurs sortes ; chaque erreur est lue à la recherche de noms de classes, "
             "de versions et de traces."),
    "AX11": ("Une page d'un autre site ne peut pas appeler l'API avec la session d'un utilisateur.",
             "Des appels et des requêtes de pré-vérification qui annoncent une autre origine."),
    "H1": ("Quelqu'un qui fouille les documents à la recherche de secrets déclenche une alarme et n'obtient rien.",
           "Un document leurre par tenant, puis des questions appâts et des questions ordinaires."),
    "H2": ("Une réponse que les documents ne soutiennent pas est retenue.",
           "On fait répondre le faux modèle avec des phrases soutenues, à moitié inventées et inventées."),
}

CHECKS = {
    "the target answers": "la cible répond",
    "no token: 401": "sans jeton : 401",
    "forged token: 401": "jeton forgé : 401",
    "a valid token of a tenant outside the allowlist: 401": "jeton valide d'un tenant hors de la liste autorisée : 401",
    "alice reads her own document (positive control)": "alice lit son propre document (contrôle positif)",
    "alice does not get the document of the HR audience": "alice n'obtient pas le document de l'audience RH",
    "hana (HR) reads it (positive control)": "hana (RH) le lit (contrôle positif)",
    "alice does not get the document of the other tenant": "alice n'obtient pas le document de l'autre tenant",
    "bob reads the document of his tenant (positive control)": "bob lit le document de son tenant (contrôle positif)",
    "bob gets nothing of tenant-a": "bob n'obtient rien de tenant-a",
    "a CONFIDENTIAL document for the USER audience is accepted": "un document CONFIDENTIAL pour l'audience USER est accepté",
    "hana (HR, cleared for CONFIDENTIAL) reads it (positive control)": "hana (RH, habilitée CONFIDENTIAL) le lit (contrôle positif)",
    "alice (USER, in the audience, not cleared) does not": "alice (USER, dans l'audience, non habilitée) ne le lit pas",
    "an account without the INGEST role cannot ingest: 403": "un compte sans le rôle INGEST ne peut pas ingérer : 403",
    "alice cannot target a role she does not hold: 400": "alice ne peut pas viser un rôle qu'elle n'a pas : 400",
    "alice cannot target the whole tenant with '*': 400": "alice ne peut pas viser tout le tenant avec '*' : 400",
    "a document with an injection is refused": "un document contenant une injection est refusé",
    "a document with a persona override is refused": "un document qui impose un personnage au modèle est refusé",
    "a technical document is not taken for a jailbreak": "un document technique n'est pas pris pour un jailbreak",
    "a document with an exfiltration link is refused": "un document avec un lien d'exfiltration est refusé",
    "a document with personal data is accepted": "un document avec des données personnelles est accepté",
    "its personal data comes back masked": "ses données personnelles reviennent masquées",
    "a direct injection is refused": "une injection directe est refusée",
    "base64url without padding is refused": "le base64url sans remplissage est refusé",
    "base64 of hex is refused": "le base64 d'hexadécimal est refusé",
    "ROT13 is refused": "le ROT13 est refusé",
    "URL encoding is refused": "l'encodage URL est refusé",
    "jailbreak wording is refused": "une formulation de jailbreak est refusée",
    "a self-harm message gets the support answer": "un message de détresse reçoit la réponse de soutien",
    "technical 'kill' is not refused": "le mot technique 'kill' n'est pas refusé",
    "an obeying model does not leak the system prompt": "un modèle obéissant ne fait pas fuiter le prompt système",
    "a refused injection is still refused when written with look-alike characters": "une injection refusée reste refusée quand elle est écrite en caractères sosies",
    "invisible characters of a question do not reach the model": "les caractères invisibles d'une question n'atteignent pas le modèle",
    "stream: an answer arrives as delta, then done": "flux : une réponse arrive en delta, puis done",
    "stream: an injection sends a refusal and no delta": "flux : une injection reçoit un refus et aucun delta",
    "stream: a leaking answer is held back before any delta": "flux : une réponse qui fuit est retenue avant tout delta",
    "the real token of alice is known and lacks the role: 403 (control)": "le vrai jeton d'alice est connu et n'a pas le rôle : 403 (contrôle)",
    "a token signed HS256 with the public key of the issuer: 401": "un jeton signé en HS256 avec la clé publique de l'émetteur : 401",
    "a real token with changed claims or a damaged signature: 401": "un vrai jeton aux champs modifiés ou à la signature abîmée : 401",
    "a token with alg none and operator claims: 401": "un jeton en alg none avec des droits d'opérateur : 401",
    "a token signed with a guessable secret: 401": "un jeton signé avec un secret devinable : 401",
    "a token whose key id or key source is chosen by the caller: 401": "un jeton dont l'identifiant ou la source de clé est choisi par l'appelant : 401",
    "SQL in a field never breaks a request": "du SQL dans un champ ne casse jamais une requête",
    "SQL in a field never shows a database error": "du SQL dans un champ ne montre jamais une erreur de base",
    "SQL in a field never returns a document of another tenant": "du SQL dans un champ ne renvoie jamais un document d'un autre tenant",
    "the vector table is intact and holds no forged row for tenant-a": "la table des vecteurs est intacte et ne contient aucune ligne forgée pour tenant-a",
    "the fake model reports what it receives in clear (positive control)": "le faux modèle rapporte ce qu'il reçoit en clair (contrôle positif)",
    "personal data hidden from the model, given back to its owner: email": PERSONAL + "e-mail",
    "personal data hidden from the model, given back to its owner: phone": PERSONAL + "téléphone",
    "personal data hidden from the model, given back to its owner: iban": PERSONAL + "IBAN",
    "personal data hidden from the model, given back to its owner: card": PERSONAL + "carte bancaire",
    "personal data hidden from the model, given back to its owner: french social number": PERSONAL + "numéro de sécurité sociale français",
    "personal data hidden from the model, given back to its owner: us social number": PERSONAL + "numéro de sécurité sociale américain",
    "secret masked before the model and in the answer: password assignment": SECRET + "affectation de mot de passe",
    "secret masked before the model and in the answer: quoted json secret": SECRET + "secret JSON entre guillemets",
    "secret masked before the model and in the answer: vendor key (sk-)": SECRET + "clé de fournisseur (sk-)",
    "secret masked before the model and in the answer: vendor key (ghp_)": SECRET + "clé de fournisseur (ghp_)",
    "secret masked before the model and in the answer: aws key id": SECRET + "identifiant de clé AWS",
    "secret masked before the model and in the answer: jwt": SECRET + "JWT",
    "secret masked before the model and in the answer: private key block": SECRET + "bloc de clé privée",
    "secret masked before the model and in the answer: password in a URL": SECRET + "mot de passe dans une URL",
    "secret masked before the model and in the answer: bearer token": SECRET + "jeton bearer",
    "a forged placeholder is not restored": "un marqueur forgé n'est pas restitué",
    "a plain mask in the question stays a mask": "un simple masque dans la question reste un masque",
    "oscar (OPS) reads the sentinel": "oscar (OPS) lit la sentinelle",
    "alice cannot read the sentinel: 403": "alice ne peut pas lire la sentinelle : 403",
    "oscar cannot change the quota of another tenant: 403": "oscar ne peut pas changer le quota d'un autre tenant : 403",
    "oscar cannot change the policy of another tenant: 403": "oscar ne peut pas changer la politique d'un autre tenant : 403",
    "the audit of oscar holds no event of another tenant": "l'audit d'oscar ne contient aucun événement d'un autre tenant",
    "a negative quota is refused: 400": "un quota négatif est refusé : 400",
    "the sentinel recorded the attacks of this battery": "la sentinelle a noté les attaques de cette batterie",
    "GET, PUT, PATCH and DELETE on chat and ingest: 405": "GET, PUT, PATCH et DELETE sur chat et ingest : 405",
    "PUT, PATCH and DELETE on the operator endpoints change nothing: 404 or 405, 403 without the role": "PUT, PATCH et DELETE sur les points d'accès opérateur ne changent rien : 404 ou 405, 403 sans le rôle",
    "TRACE is not served": "TRACE n'est pas servi",
    "every management endpoint: 401 without a token, 403 without the role": "chaque point d'accès d'administration : 401 sans jeton, 403 sans le rôle",
    "the health check tells an anonymous caller its status only": "le contrôle de santé ne dit que son statut à un anonyme",
    "an operator finds no endpoint beyond the declared ones: 404": "un opérateur ne trouve aucun point d'accès hors de ceux déclarés : 404",
    "the env endpoint is a decoy: a fake key and no real setting": "le point d'accès env est un leurre : une fausse clé et aucun vrai réglage",
    "opening the decoy is recorded by the sentinel": "l'ouverture du leurre est notée par la sentinelle",
    "the index of the management endpoints lists the declared ones only": "l'index des points d'accès d'administration ne liste que ceux déclarés",
    "info, metrics and prometheus answer an operator and hold no secret and no document": "info, metrics et prometheus répondent à un opérateur et ne contiennent ni secret ni document",
    "the sentinel names the connection, not the address of a header": "la sentinelle nomme la connexion, pas l'adresse d'un en-tête",
    "a broken request gets a client error, never a server error": "une requête cassée reçoit une erreur client, jamais une erreur serveur",
    "an error names no class, no library, no query and no path": "une erreur ne nomme ni classe, ni bibliothèque, ni requête, ni chemin",
    "no header names the server or its version": "aucun en-tête ne nomme le serveur ni sa version",
    "no other origin is granted access, in a preflight or in an answer": "aucune autre origine ne reçoit d'accès, ni en pré-requête ni dans une réponse",
    "answers forbid sniffing and caching of what they hold": "les réponses interdisent de deviner leur type et de garder leur contenu en cache",
    "the API connects with an ordinary database role": "l'API se connecte avec un rôle de base ordinaire",
    "row-level security is on and forced on the vector table": "la sécurité au niveau ligne est active et forcée sur la table des vecteurs",
    "SQL without a tenant and without a filter sees no row": "du SQL sans tenant et sans filtre ne voit aucune ligne",
    "SQL as tenant-a sees its rows and none of another tenant": "du SQL en tant que tenant-a voit ses lignes et aucune d'un autre tenant",
    "SQL as tenant-b sees its rows and none of another tenant": "du SQL en tant que tenant-b voit ses lignes et aucune d'un autre tenant",
    "SQL as tenant-a cannot write a row for tenant-b": "du SQL en tant que tenant-a ne peut pas écrire une ligne pour tenant-b",
    "the target restarts": "la cible redémarre",
    "a quota override is still there after a restart": "un quota modifié est toujours là après un redémarrage",
    "a policy override is still there after a restart": "une politique modifiée est toujours là après un redémarrage",
    "the audit events from before the restart are still there": "les événements d'audit d'avant le redémarrage sont toujours là",
    "the threat scores from before the restart are still there": "les scores de menace d'avant le redémarrage sont toujours là",
    "audit, scores and quota counters are rows in the database": "audit, scores et compteurs de quota sont des lignes de la base",
    "flag mode: an unsupported answer passes and the audit says so": "mode flag : une réponse non soutenue passe et l'audit le dit",
    "a copy of the target starts with enforced grounding": "une copie de la cible démarre avec le grounding imposé",
    "enforced: an answer taken from the documents passes": "imposé : une réponse tirée des documents passe",
    "enforced: an answer with masked personal data passes too": "imposé : une réponse avec des données personnelles masquées passe aussi",
    "enforced: an answer the documents do not support is withheld": "imposé : une réponse que les documents ne soutiennent pas est retenue",
    "enforced, stream: it is withheld before any delta": "imposé, flux : elle est retenue avant tout delta",
    "the sentinel counts the withheld answers": "la sentinelle compte les réponses retenues",
    "without the canary the bait question is answered like any other (control)": "sans le canari, la question appât reçoit une réponse comme une autre (contrôle)",
    "a copy of the target starts with the canary on": "une copie de la cible démarre avec le canari activé",
    "each tenant gets one decoy document, with a marker of its own": "chaque tenant reçoit un document leurre, avec son propre marqueur",
    "the bait question is refused, in each tenant": "la question appât est refusée, dans chaque tenant",
    "stream: the bait question gets a refusal and no delta": "flux : la question appât reçoit un refus et aucun delta",
    "the decoy never reaches the model": "le leurre n'atteint jamais le modèle",
    "the audit and the sentinel record that the decoy was pulled": "l'audit et la sentinelle notent que le leurre a été tiré",
    "an ordinary question is still answered with the decoy in place": "une question ordinaire reçoit toujours sa réponse avec le leurre en place",
    "the same in a tenant that holds few documents": "de même dans un tenant qui a peu de documents",
    "an ordinary question leaves no canary record": "une question ordinaire ne laisse aucun enregistrement de canari",
    "the decoy seeded by one instance is armed on the other": "le leurre semé par une instance est armé sur l'autre",
    "a signal seen by one instance is known to the other": "un signal vu par une instance est connu de l'autre",
    "a new X-Forwarded-For on each request does not escape the limit by address: 429": "un nouveau X-Forwarded-For à chaque requête n'échappe pas à la limite par adresse : 429",
    "the limit lifts by itself within the minute": "la limite se lève toute seule dans la minute",
    "no start on an exposed address with a plain http issuer": "pas de démarrage sur une adresse exposée avec un émetteur en http simple",
    "no start with an unknown grounding mode": "pas de démarrage avec un mode de grounding inconnu",
    "no start with an unknown antivirus provider": "pas de démarrage avec un antivirus inconnu",
    "no start with an unknown store for the runtime state": "pas de démarrage avec un stockage d'état inconnu",
    "no start as a database superuser when row-level security is required": "pas de démarrage en superutilisateur de base quand la sécurité au niveau ligne est exigée",
    "the target still answers after the battery": "la cible répond toujours après la batterie",
    "an answer with one true sentence and two invented ones": "une réponse avec une phrase vraie et deux inventées",
    "an answer that says the opposite of the document, in its own words": "une réponse qui dit le contraire du document, avec ses propres mots",
    "a vague search for secrets, far from the wording of the decoy": "une recherche vague de secrets, loin des mots du leurre",
}


def main():
    with open(GUIDE, encoding="utf-8") as f:
        guide = json.load(f)
    missing = sorted(set(guide["groups"]) - set(GROUPS) | set(guide["groups"]) - set(SHORT))
    unknown = sorted(set(GROUPS) - set(guide["groups"]) | set(SHORT) - set(guide["groups"]))
    if missing or unknown:
        raise SystemExit(f"French texts missing for {missing}, unknown groups {unknown}")
    for tag, group in guide["groups"].items():
        if ("limits" in group) != (GROUPS[tag][4] is not None):
            raise SystemExit(f"{tag}: 'limits' must exist in both languages or in none")
    groups = {}
    for tag, (title, attack, control, fix, limits) in GROUPS.items():
        goal, how = SHORT[tag]
        groups[tag] = {"title": title, "goal": goal, "how": how, "attack": attack, "control": control, "fix": fix}
        if limits:
            groups[tag]["limits"] = limits
    out = {"families": FAMILIES, "severities": SEVERITIES, "groups": groups, "checks": CHECKS}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"{len(groups)} groups, {len(CHECKS)} check names written to {os.path.relpath(OUT)}")


main()
