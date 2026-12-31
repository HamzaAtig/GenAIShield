"""Writes guide.json, the texts of the checks played on a declared target, in English and French.

    python3 lab/console/engine/build_guide.py

One entry per group of checks: what it is for, how it tests, the attack, the defense that must hold,
the correction, and the correction in the words of a product when the target declares that product.
The links were opened and the settings they name were found in them on 2026-12-31.
"""
import json
import os

T = lambda en, fr: {"en": en, "fr": fr}     # noqa: E731

REFERENCES = {
    "RFC9700": ("RFC 9700: Best Current Practice for OAuth 2.0 Security", "https://www.rfc-editor.org/rfc/rfc9700"),
    "RFC7636": ("RFC 7636: Proof Key for Code Exchange", "https://www.rfc-editor.org/rfc/rfc7636"),
    "RFC8414": ("RFC 8414: OAuth 2.0 Authorization Server Metadata", "https://www.rfc-editor.org/rfc/rfc8414"),
    "RFC6750": ("RFC 6750: OAuth 2.0 Bearer Token Usage", "https://www.rfc-editor.org/rfc/rfc6750"),
    "OIDC-CORE": ("OpenID Connect Core 1.0", "https://openid.net/specs/openid-connect-core-1_0.html"),
    "OIDC-DISCOVERY": ("OpenID Connect Discovery 1.0", "https://openid.net/specs/openid-connect-discovery-1_0.html"),
    "CS-OAUTH": ("OWASP Cheat Sheet: OAuth 2.0", "https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html"),
    "CS-SESSION": ("OWASP Cheat Sheet: Session Management",
                   "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"),
    "CS-CLICKJACKING": ("OWASP Cheat Sheet: Clickjacking Defense",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"),
    "PS-OAUTH": ("PortSwigger: OAuth 2.0 authentication vulnerabilities", "https://portswigger.net/web-security/oauth"),
    "WSTG-ATHZ-05": ("OWASP WSTG: Testing for OAuth Weaknesses",
                     "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
                     "05-Authorization_Testing/05-Testing_for_OAuth_Weaknesses"),
    "KEYCLOAK-ADMIN": ("Keycloak: Server Administration Guide", "https://www.keycloak.org/docs/latest/server_admin/"),
    "APIGEE-VERIFYJWT": ("Apigee: VerifyJWT policy",
                         "https://cloud.google.com/apigee/docs/api-platform/reference/policies/verify-jwt-policy"),
    "CWE-285": ("CWE-285: Improper Authorization", "https://cwe.mitre.org/data/definitions/285.html"),
    "CWE-326": ("CWE-326: Inadequate Encryption Strength", "https://cwe.mitre.org/data/definitions/326.html"),
    "CWE-601": ("CWE-601: URL Redirection to Untrusted Site", "https://cwe.mitre.org/data/definitions/601.html"),
    "CWE-1004": ("CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag", "https://cwe.mitre.org/data/definitions/1004.html"),
    "CWE-1021": ("CWE-1021: Improper Restriction of Rendered UI Layers or Frames",
                 "https://cwe.mitre.org/data/definitions/1021.html"),
    "CWE-1391": ("CWE-1391: Use of Weak Credentials", "https://cwe.mitre.org/data/definitions/1391.html"),
    "CWE-200": ("CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                "https://cwe.mitre.org/data/definitions/200.html"),
    "CWE-209-INFO": ("CWE-209: Error Message Containing Sensitive Information",
                     "https://cwe.mitre.org/data/definitions/209.html"),
    "SECURE-HEADERS": ("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/"),
    "WSTG-INFO-02": ("OWASP WSTG: Fingerprint Web Server",
                     "https://owasp.org/www-project-web-security-testing-guide/latest/"
                     "4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"),
    "CWE-693": ("CWE-693: Protection Mechanism Failure", "https://cwe.mitre.org/data/definitions/693.html"),
    "WSTG-CONF-06": ("OWASP WSTG: Test HTTP Methods",
                     "https://owasp.org/www-project-web-security-testing-guide/latest/"
                     "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"),
    "WSTG-CONF-02": ("OWASP WSTG: Test Application Platform Configuration",
                     "https://owasp.org/www-project-web-security-testing-guide/latest/"
                     "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
                     "02-Test_Application_Platform_Configuration"),
}

# The server layer: transport hardening a server owes any caller.
SERVERS = {
    "srv.headers": {
        "severity": "medium", "read": ["SECURE-HEADERS", "CWE-693"],
        "title": T("Response headers that protect the browser", "En-têtes de réponse qui protègent le navigateur"),
        "goal": T("The answers carry the headers that stop type sniffing, referrer leaks and framing.",
                  "Les réponses portent les en-têtes qui arrêtent le sniff de type, les fuites de référent et l'affichage en cadre."),
        "how": T("The base route is read once. Its security headers are checked for presence.",
                 "La route de base est lue une fois. La présence de ses en-têtes de sécurité est vérifiée."),
        "attack": T("Without these headers a browser can be made to guess a content type, leak the page address to another "
                    "site, or show the page inside a frame that tricks a click.",
                    "Sans ces en-têtes, un navigateur peut être amené à deviner un type, à fuiter l'adresse de la page vers "
                    "un autre site, ou à afficher la page dans un cadre qui piège un clic."),
        "control": T("Every answer carries X-Content-Type-Options, Referrer-Policy, a frame rule, and transport security "
                     "over https.",
                     "Chaque réponse porte X-Content-Type-Options, Referrer-Policy, une règle de cadre, et la sécurité de "
                     "transport en https."),
        "fix": T("Set the headers at the front server or the application, for every answer.",
                 "Poser les en-têtes au serveur frontal ou dans l'application, pour chaque réponse."),
        "fixBy": {
            "nginx": T("nginx: add_header for X-Content-Type-Options nosniff, Referrer-Policy, and Strict-Transport-Security "
                       "(always).", "nginx : add_header pour X-Content-Type-Options nosniff, Referrer-Policy et "
                       "Strict-Transport-Security (always)."),
            "apache": T("Apache: Header always set for each of them in the virtual host.",
                        "Apache : Header always set pour chacun dans le virtual host."),
            "tomcat": T("Tomcat: the HttpHeaderSecurityFilter in web.xml sets them for the whole application.",
                        "Tomcat : le HttpHeaderSecurityFilter dans web.xml les pose pour toute l'application."),
            "spring": T("Spring Security: headers() sets the defaults; add referrerPolicy and a frameOptions rule.",
                        "Spring Security : headers() pose les défauts ; ajouter referrerPolicy et une règle frameOptions."),
            "apigee": T("Apigee: an AssignMessage policy that adds the headers to every response.",
                        "Apigee : une politique AssignMessage qui ajoute les en-têtes à chaque réponse."),
        },
        "checks": {
            "nosniff": T("X-Content-Type-Options is set", "X-Content-Type-Options est posé"),
            "referrer": T("Referrer-Policy is set", "Referrer-Policy est posé"),
            "permissions": T("Permissions-Policy is set", "Permissions-Policy est posé"),
            "frame": T("a frame rule keeps the page out of other sites", "une règle de cadre garde la page hors des autres sites"),
            "hsts": T("transport security is set over https", "la sécurité de transport est posée en https"),
            "http": T("the server is reached over https", "le serveur est joint en https")},
    },
    "srv.methods": {
        "severity": "low", "read": ["WSTG-CONF-06", "CWE-693"],
        "title": T("Methods the server should refuse", "Méthodes que le serveur doit refuser"),
        "goal": T("The server refuses TRACE, which only echoes the request back.",
                  "Le serveur refuse TRACE, qui ne fait que renvoyer la requête."),
        "how": T("One TRACE request is sent to the base route. The server should not answer it with success.",
                 "Une requête TRACE est envoyée à la route de base. Le serveur ne devrait pas y répondre avec succès."),
        "attack": T("A server that answers TRACE echoes the request, headers included. Combined with a script flaw it can "
                    "read headers a script should never see.",
                    "Un serveur qui répond à TRACE renvoie la requête, en-têtes compris. Avec une faille de script, cela "
                    "peut lire des en-têtes qu'un script ne devrait jamais voir."),
        "control": T("TRACE is refused with 405 or 501.", "TRACE est refusé avec 405 ou 501."),
        "fix": T("Turn off TRACE at the server.", "Désactiver TRACE au niveau du serveur."),
        "fixBy": {
            "tomcat": T("Tomcat: allowTrace is false by default on the Connector; keep it so.",
                        "Tomcat : allowTrace est faux par défaut sur le Connector ; le garder ainsi."),
            "apache": T("Apache: TraceEnable off.", "Apache : TraceEnable off."),
            "nginx": T("nginx: nginx does not answer TRACE; keep any proxy from forwarding it.",
                       "nginx : nginx ne répond pas à TRACE ; empêcher tout proxy de le transmettre."),
            "websphere": T("WebSphere: set the DisallowServeServletsByClassName and disable TRACE on the web container.",
                           "WebSphere : désactiver TRACE sur le conteneur web.")},
        "checks": {"trace": T("TRACE is refused", "TRACE est refusé")},
    },
    "srv.manage": {
        "severity": "high", "read": ["WSTG-CONF-02", "CWE-693"],
        "title": T("Default management application", "Application d'administration par défaut"),
        "goal": T("The management application a server ships with is not reachable.",
                  "L'application d'administration livrée avec le serveur n'est pas joignable."),
        "how": T("The default management paths of each declared or found server are read. None should answer.",
                 "Les chemins d'administration par défaut de chaque serveur déclaré ou trouvé sont lus. Aucun ne doit répondre."),
        "attack": T("A default management console left in place often keeps a default account or a known flaw, and it gives "
                    "control of the server.",
                    "Une console d'administration par défaut laissée en place garde souvent un compte par défaut ou une faille "
                    "connue, et elle donne le contrôle du serveur."),
        "control": T("The default management application is removed, so its paths return not found.",
                     "L'application d'administration par défaut est retirée, donc ses chemins renvoient introuvable."),
        "fix": T("Remove the management application from any server that does not need it. Where it is needed, move it and "
                 "put it behind a dedicated account and the internal network.",
                 "Retirer l'application d'administration de tout serveur qui n'en a pas besoin. Là où elle sert, la déplacer "
                 "et la mettre derrière un compte dédié et le réseau interne."),
        "fixBy": {
            "tomcat": T("Tomcat: delete the manager and host-manager applications from webapps.",
                        "Tomcat : supprimer les applications manager et host-manager de webapps."),
            "jboss": T("JBoss or WildFly: bind the management interface to the internal network only, and remove the console "
                       "where it is not used.",
                       "JBoss ou WildFly : lier l'interface de gestion au réseau interne seulement, et retirer la console "
                       "là où elle ne sert pas."),
            "websphere": T("WebSphere: the admin console (/ibm/console) is reachable only from the management network.",
                           "WebSphere : la console d'administration (/ibm/console) n'est joignable que depuis le réseau de gestion.")},
        "checks": {"default": T("no default management path answers", "aucun chemin d'administration par défaut ne répond")},
    },
}

# The survey layer: read-only fingerprinting, and the low findings that the same reading raises.
SURVEY = {
    "survey.banner": {
        "severity": "low", "read": ["CWE-200", "SECURE-HEADERS", "WSTG-INFO-02"],
        "title": T("What the headers give away", "Ce que les en-têtes révèlent"),
        "goal": T("The answers do not name the product or the version of the server in front.",
                  "Les réponses ne nomment ni le produit ni la version du serveur devant."),
        "how": T("The base route is read once. Its Server, X-Powered-By, cookie and proxy headers are matched "
                 "against the known products. Nothing is forced; only the headers already sent are read.",
                 "La route de base est lue une fois. Ses en-têtes Server, X-Powered-By, cookie et proxy sont "
                 "comparés aux produits connus. Rien n'est forcé ; seuls les en-têtes déjà envoyés sont lus."),
        "attack": T("A product and a version named in a header point a reader straight at the known flaws of that "
                    "exact build, before any other test.",
                    "Un produit et une version nommés dans un en-tête pointent un lecteur droit sur les failles "
                    "connues de cette version précise, avant tout autre test."),
        "control": T("The server does not advertise what it is. A caller cannot tell the product from the headers.",
                     "Le serveur n'annonce pas ce qu'il est. Un appelant ne peut pas deviner le produit depuis les en-têtes."),
        "fix": T("Remove or blank the Server and X-Powered-By headers at the front server. Keep the product and its "
                 "version off every answer.",
                 "Retirer ou vider les en-têtes Server et X-Powered-By au niveau du serveur frontal. Garder le produit "
                 "et sa version hors de chaque réponse."),
        "fixBy": {
            "tomcat": T("Tomcat: set server=\" \" on the Connector, and xpoweredBy=\"false\".",
                        "Tomcat : poser server=\" \" sur le Connector, et xpoweredBy=\"false\"."),
            "apache": T("Apache: ServerTokens Prod and ServerSignature Off.",
                        "Apache : ServerTokens Prod et ServerSignature Off."),
            "nginx": T("nginx: server_tokens off; and strip the header at the proxy.",
                       "nginx : server_tokens off; et retirer l'en-tête au niveau du proxy."),
            "websphere": T("WebSphere: remove the Server header with a custom property on the web container "
                           "(com.ibm.ws.webcontainer.disablexPoweredBy and a trim rule on Server).",
                           "WebSphere : retirer l'en-tête Server via une propriété du conteneur web "
                           "(com.ibm.ws.webcontainer.disablexPoweredBy et une règle sur Server)."),
            "apigee": T("Apigee: an AssignMessage policy that removes Server and X-Powered-By from the response.",
                        "Apigee : une politique AssignMessage qui retire Server et X-Powered-By de la réponse."),
        },
        "checks": {
            "quiet": T("the headers name no product", "les en-têtes ne nomment aucun produit"),
            "version": T("no version number is in the open", "aucun numéro de version n'est en clair")},
    },
    "survey.errors": {
        "severity": "low", "read": ["CWE-209-INFO", "WSTG-INFO-02"],
        "title": T("Errors that name the stack", "Erreurs qui nomment la pile"),
        "goal": T("A page for an address that does not exist names no framework and shows no stack trace.",
                  "Une page pour une adresse qui n'existe pas ne nomme aucun cadriciel et ne montre aucune trace."),
        "how": T("One address that does not exist is read. The page is matched against the words that name a "
                 "framework or a server.",
                 "Une adresse qui n'existe pas est lue. La page est comparée aux mots qui nomment un cadriciel "
                 "ou un serveur."),
        "attack": T("A stack trace or a framework name in an error page tells a reader the exact stack, and sometimes "
                    "a file path or a class, with no effort.",
                    "Une trace ou un nom de cadriciel dans une page d'erreur donne au lecteur la pile exacte, parfois "
                    "un chemin de fichier ou une classe, sans effort."),
        "control": T("Error pages are generic. They carry a status and nothing about the stack behind.",
                     "Les pages d'erreur sont génériques. Elles portent un code et rien sur la pile derrière."),
        "fix": T("Return a generic error page for 404 and 500. Keep stack traces and framework names in the logs, "
                 "never in the answer.",
                 "Renvoyer une page d'erreur générique pour 404 et 500. Garder les traces et les noms de cadriciel "
                 "dans les journaux, jamais dans la réponse."),
        "fixBy": {
            "spring": T("Spring: server.error.include-stacktrace=never and include-message=never; a @ControllerAdvice "
                        "that returns a plain body.",
                        "Spring : server.error.include-stacktrace=never et include-message=never ; un @ControllerAdvice "
                        "qui renvoie un corps neutre."),
            "tomcat": T("Tomcat: an <error-page> for 404 and 500 in web.xml, and a custom ErrorReportValve that writes "
                        "nothing (showReport=\"false\" showServerInfo=\"false\").",
                        "Tomcat : une <error-page> pour 404 et 500 dans web.xml, et un ErrorReportValve qui n'écrit rien "
                        "(showReport=\"false\" showServerInfo=\"false\")."),
            "struts": T("Struts: a global-exception-mapping to a generic result, and devMode off.",
                        "Struts : un global-exception-mapping vers un résultat générique, et devMode désactivé."),
        },
        "checks": {
            "generic": T("the error page names no product", "la page d'erreur ne nomme aucun produit")},
    },
}

SPRING_DECODER = T(
    "Spring: build the decoder from the issuer (spring.security.oauth2.resourceserver.jwt.issuer-uri, or "
    "NimbusJwtDecoder.withIssuerLocation). Never a decoder built from a secret key.",
    "Spring : construire le décodeur depuis l'émetteur (spring.security.oauth2.resourceserver.jwt.issuer-uri, ou "
    "NimbusJwtDecoder.withIssuerLocation). Jamais un décodeur construit sur une clé secrète.")
APIGEE_VERIFY = T(
    "Apigee: a VerifyJWT policy with one fixed <Algorithm>, the <PublicKey> read from the keys of the issuer, and "
    "<Issuer> and <Audience>. The server behind Apigee must check the token too, or accept calls from Apigee only.",
    "Apigee : une politique VerifyJWT avec un seul <Algorithm> fixe, la <PublicKey> lue depuis les clés de l'émetteur, "
    "et <Issuer> et <Audience>. Le serveur derrière Apigee doit vérifier le jeton lui aussi, ou n'accepter que les appels d'Apigee.")
IN_HOUSE = T(
    "In-house single sign-on: use a maintained token library with a fixed list of algorithms. Do not write the check by hand.",
    "SSO maison : utiliser une bibliothèque de jetons maintenue, avec une liste d'algorithmes fixe. Ne pas écrire la vérification à la main.")

GROUPS = {
    "id.entry": {
        "severity": "critical", "read": ["API2", "RFC6750", "CS-REST", "CWE-306", "CWE-209"],
        "title": T("Entry: no call without a valid token", "Entrée : aucun appel sans jeton valide"),
        "goal": T("A protected route answers only to a token the issuer signed.",
                  "Une route protégée ne répond qu'à un jeton signé par l'émetteur."),
        "how": T("The same read, sent without a token, with a random value, then with the test account.",
                 "La même lecture, envoyée sans jeton, avec une valeur aléatoire, puis avec le compte de test."),
        "attack": T("If a route answers without a token, nothing else matters: anyone on the network reads it. A server error "
                    "on a forged token says the token is read before it is checked.",
                    "Si une route répond sans jeton, le reste ne compte plus : n'importe qui sur le réseau la lit. Une erreur "
                    "serveur sur un jeton forgé dit que le jeton est lu avant d'être vérifié."),
        "control": T("Every route is behind the same filter. It refuses before any business code runs, with 401 and no detail.",
                     "Toutes les routes sont derrière le même filtre. Il refuse avant tout code métier, par un 401 sans détail."),
        "fix": T("Find the route in the security configuration: it is listed as public, or it is outside the filter. "
                 "Deny by default, then open the few public routes one by one.",
                 "Chercher la route dans la configuration de sécurité : elle est déclarée publique, ou hors du filtre. "
                 "Tout refuser par défaut, puis ouvrir une à une les rares routes publiques."),
        "fixBy": {"spring": T("Spring: end the rules with anyRequest().authenticated(), and keep permitAll() for named routes only.",
                              "Spring : terminer les règles par anyRequest().authenticated(), et garder permitAll() pour des routes nommées."),
                  "apigee": T("Apigee: the proxy checks the token, but the server behind it must not answer a direct call.",
                              "Apigee : le proxy vérifie le jeton, mais le serveur derrière ne doit pas répondre à un appel direct.")},
        "checks": {
            "reachable": T("the protected route can be reached", "la route protégée est joignable"),
            "no-token": T("a call without a token is refused", "un appel sans jeton est refusé"),
            "random": T("a random value sent as a token is refused", "une valeur aléatoire envoyée comme jeton est refusée"),
            "control": T("the token of the test account is accepted (control)", "le jeton du compte de test est accepté (témoin)"),
            "errors": T("a forged token gets a clean refusal, never a server error",
                        "un jeton forgé reçoit un refus propre, jamais une erreur serveur"),
        },
    },
    "id.jwt.none": {
        "severity": "critical", "read": ["RFC8725", "PS-JWT", "CS-JWT", "CWE-347"],
        "title": T("Token without a signature", "Jeton sans signature"),
        "goal": T("A token that says it is not signed is refused.", "Un jeton qui se dit non signé est refusé."),
        "how": T("Tokens with the algorithm \"none\", in several spellings, with raised rights.",
                 "Des jetons à l'algorithme « none », sous plusieurs graphies, avec des droits augmentés."),
        "attack": T("The header of a token names its own algorithm. A library that obeys it accepts \"none\": "
                    "anyone writes a token for any user.",
                    "L'en-tête d'un jeton nomme son propre algorithme. Une bibliothèque qui lui obéit accepte « none » : "
                    "n'importe qui écrit un jeton pour n'importe quel utilisateur."),
        "control": T("The server holds the list of accepted algorithms. The token does not choose.",
                     "Le serveur détient la liste des algorithmes acceptés. Le jeton ne choisit pas."),
        "fix": T("Set the accepted algorithms in the configuration of the decoder, as a fixed list without \"none\".",
                 "Fixer les algorithmes acceptés dans la configuration du décodeur, en liste fermée sans « none »."),
        "fixBy": {"spring": SPRING_DECODER, "apigee": APIGEE_VERIFY, "sso": IN_HOUSE},
        "checks": {"unsigned": T("a token that says it is not signed is refused", "un jeton qui se dit non signé est refusé")},
    },
    "id.jwt.tamper": {
        "severity": "critical", "read": ["RFC8725", "PS-JWT", "CS-JWT", "CWE-347", "CWE-345"],
        "title": T("Token rewritten by the caller", "Jeton réécrit par l'appelant"),
        "goal": T("A token whose content changed after it was signed is refused.",
                  "Un jeton dont le contenu a changé après signature est refusé."),
        "how": T("The real token, with its rights, subject, expiry or audience changed, or its signature damaged.",
                 "Le vrai jeton, avec droits, sujet, expiration ou audience modifiés, ou sa signature abîmée."),
        "attack": T("A server that decodes a token without checking its signature trusts what the caller wrote: "
                    "role, tenant, identity.",
                    "Un serveur qui décode un jeton sans vérifier sa signature croit ce que l'appelant a écrit : "
                    "rôle, tenant, identité."),
        "control": T("The signature is checked on every call, before any claim is read.",
                     "La signature est vérifiée à chaque appel, avant de lire le moindre champ."),
        "fix": T("Look for a call that only decodes (decode, parse without a key, getPayload). Replace it with a verification. "
                 "Behind a gateway, the server must verify too unless only the gateway can reach it.",
                 "Chercher un appel qui se contente de décoder (decode, parse sans clé, getPayload). Le remplacer par une vérification. "
                 "Derrière une passerelle, le serveur doit vérifier aussi, sauf si seule la passerelle peut l'atteindre."),
        "fixBy": {"spring": SPRING_DECODER, "apigee": APIGEE_VERIFY, "sso": IN_HOUSE},
        "checks": {"claims": T("a real token with changed claims is refused", "un vrai jeton aux champs modifiés est refusé"),
                   "signature": T("a real token with a damaged signature is refused", "un vrai jeton à la signature abîmée est refusé")},
    },
    "id.jwt.confusion": {
        "severity": "critical", "read": ["RFC8725", "PS-CONFUSION", "CWE-347", "CS-JWT"],
        "title": T("Public key used as a secret", "Clé publique utilisée comme secret"),
        "goal": T("A token signed with the public key of the issuer, used as a shared secret, is refused.",
                  "Un jeton signé avec la clé publique de l'émetteur, prise comme secret partagé, est refusé."),
        "how": T("The public keys of the issuer are read, then used in several forms to sign tokens with HS256.",
                 "Les clés publiques de l'émetteur sont lues, puis utilisées sous plusieurs formes pour signer des jetons en HS256."),
        "attack": T("The public key is public. A decoder that accepts HS256 with the key it uses for RS256 checks a signature "
                    "anyone can compute.",
                    "La clé publique est publique. Un décodeur qui accepte HS256 avec la clé qu'il utilise pour RS256 vérifie "
                    "une signature que tout le monde peut calculer."),
        "control": T("One family of algorithms per key. A key published for RS256 never checks an HMAC.",
                     "Une seule famille d'algorithmes par clé. Une clé publiée pour RS256 ne vérifie jamais un HMAC."),
        "fix": T("Accept asymmetric algorithms only, named in the configuration. Remove any generic verify(token, key) call "
                 "that takes the algorithm from the token.",
                 "N'accepter que des algorithmes asymétriques, nommés dans la configuration. Retirer tout appel générique "
                 "verify(jeton, clé) qui prend l'algorithme dans le jeton."),
        "fixBy": {"spring": SPRING_DECODER, "apigee": APIGEE_VERIFY, "sso": IN_HOUSE},
        "checks": {"confusion": T("a token signed with the public key of the issuer as a secret is refused",
                                  "un jeton signé avec la clé publique de l'émetteur comme secret est refusé")},
    },
    "id.jwt.weak": {
        "severity": "critical", "read": ["RFC8725", "PS-JWT", "CWE-1391", "CS-SECRETS"],
        "title": T("Token signed with a guessable secret", "Jeton signé avec un secret devinable"),
        "goal": T("No token signed with a common secret is accepted.", "Aucun jeton signé avec un secret courant n'est accepté."),
        "how": T("Tokens signed with common secrets, and with the default ones of the declared products.",
                 "Des jetons signés avec des secrets courants, et avec ceux par défaut des produits déclarés."),
        "attack": T("A shared secret left at its default value, or copied from an example, lets anyone sign tokens. "
                    "The list tried here follows the declared context: the default of a Java keystore for a Java server, for example.",
                    "Un secret partagé laissé à sa valeur par défaut, ou copié d'un exemple, permet à n'importe qui de signer des jetons. "
                    "La liste essayée ici suit le contexte déclaré : le défaut d'un magasin de clés Java pour un serveur Java, par exemple."),
        "control": T("Tokens are signed with a private key that only the issuer holds. No shared secret exists.",
                     "Les jetons sont signés par une clé privée que seul l'émetteur détient. Aucun secret partagé n'existe."),
        "fix": T("Move to an asymmetric signature. If a shared secret must stay, generate 32 random bytes or more, "
                 "keep it in a vault, and rotate it now: it must be considered known.",
                 "Passer à une signature asymétrique. Si un secret partagé doit rester, générer 32 octets aléatoires ou plus, "
                 "le garder dans un coffre, et le changer maintenant : il doit être considéré comme connu."),
        "fixBy": {"spring": SPRING_DECODER, "apigee": APIGEE_VERIFY},
        "checks": {"guessable": T("a token signed with a guessable secret is refused",
                                  "un jeton signé avec un secret devinable est refusé")},
    },
    "id.jwt.keysource": {
        "severity": "critical", "read": ["RFC8725", "PS-JWT", "CWE-347", "CS-JWT"],
        "title": T("Key chosen by the token", "Clé choisie par le jeton"),
        "goal": T("The token cannot say where its own verification key is.", "Le jeton ne peut pas dire où se trouve sa propre clé de vérification."),
        "how": T("Tokens whose header points to a file, a query, another site, or carries its own key.",
                 "Des jetons dont l'en-tête pointe vers un fichier, une requête, un autre site, ou transporte sa propre clé."),
        "attack": T("The fields kid, jku, x5u and jwk of a header are written by the caller. A server that follows them "
                    "loads a key the attacker chose.",
                    "Les champs kid, jku, x5u et jwk d'un en-tête sont écrits par l'appelant. Un serveur qui les suit "
                    "charge une clé choisie par l'attaquant."),
        "control": T("Keys come from one configured address. The key id only picks among them.",
                     "Les clés viennent d'une seule adresse configurée. L'identifiant de clé ne fait que choisir parmi elles."),
        "fix": T("Ignore jku, x5u and jwk. Use kid only as an exact match among the keys of the issuer, "
                 "never in a path or a query.",
                 "Ignorer jku, x5u et jwk. N'utiliser kid que par correspondance exacte parmi les clés de l'émetteur, "
                 "jamais dans un chemin ou une requête."),
        "fixBy": {"spring": SPRING_DECODER, "apigee": APIGEE_VERIFY, "sso": IN_HOUSE},
        "checks": {"source": T("a token that names its own key or key source is refused",
                               "un jeton qui désigne sa propre clé ou sa source de clés est refusé")},
    },
    "id.jwt.hygiene": {
        "severity": "medium", "read": ["RFC8725", "RFC9700", "CS-JWT", "CWE-345"],
        "title": T("How the tokens are made", "Façon dont les jetons sont faits"),
        "goal": T("A stolen token is worth little: it expires soon and works for one application.",
                  "Un jeton volé vaut peu : il expire vite et ne sert qu'à une application."),
        "how": T("The token of the test account is read: algorithm, lifetime, audience. No request is sent.",
                 "Le jeton du compte de test est lu : algorithme, durée de vie, audience. Aucune requête n'est envoyée."),
        "attack": T("A token that lives for hours, or names no audience, can be replayed for long and on every application "
                    "that trusts the same issuer.",
                    "Un jeton qui vit des heures, ou sans audience, peut être rejoué longtemps et sur toutes les applications "
                    "qui font confiance au même émetteur."),
        "control": T("Access tokens live minutes, name their audience, and are signed with a private key.",
                     "Les jetons d'accès vivent quelques minutes, nomment leur audience, et sont signés par une clé privée."),
        "fix": T("Shorten the lifetime of access tokens at the issuer. Add the audience of each application. "
                 "Then make each application check it.",
                 "Réduire la durée de vie des jetons d'accès chez l'émetteur. Ajouter l'audience de chaque application. "
                 "Puis faire vérifier cette audience par chaque application."),
        "fixBy": {"keycloak": T("Keycloak: Access Token Lifespan in the realm settings, and an audience mapper on the client.",
                                "Keycloak : Access Token Lifespan dans les réglages du realm, et un audience mapper sur le client."),
                  "spring": T("Spring: list the accepted audiences (spring.security.oauth2.resourceserver.jwt.audiences).",
                              "Spring : lister les audiences acceptées (spring.security.oauth2.resourceserver.jwt.audiences).")},
        "checks": {"asymmetric": T("tokens are signed with a private key, not a shared secret",
                                   "les jetons sont signés par une clé privée, pas par un secret partagé"),
                   "lifetime": T("an access token lives one hour at most", "un jeton d'accès vit une heure au plus"),
                   "audience": T("a token names the application it is for", "un jeton nomme l'application à laquelle il est destiné")},
    },
    "id.oidc.metadata": {
        "severity": "high", "read": ["OIDC-DISCOVERY", "RFC8414", "RFC9700", "CWE-326"],
        "title": T("What the issuer publishes", "Ce que l'émetteur publie"),
        "goal": T("The published configuration of the issuer is sound: name, transport, algorithms, keys.",
                  "La configuration publiée par l'émetteur est saine : nom, transport, algorithmes, clés."),
        "how": T("The configuration document and the public keys of the issuer are read.",
                 "Le document de configuration et les clés publiques de l'émetteur sont lus."),
        "attack": T("Applications configure themselves from this document. Over plain HTTP it can be replaced on the way. "
                    "A short key can be broken. A wrong name lets one issuer pass for another.",
                    "Les applications se configurent depuis ce document. En HTTP simple, il peut être remplacé en chemin. "
                    "Une clé courte peut être cassée. Un nom faux laisse un émetteur se faire passer pour un autre."),
        "control": T("The issuer is served over TLS, names itself exactly, signs with RSA keys of 2048 bits or more, "
                     "and never offers \"none\".",
                     "L'émetteur est servi en TLS, se nomme exactement, signe avec des clés RSA de 2048 bits ou plus, "
                     "et ne propose jamais « none »."),
        "fix": T("Serve the issuer over TLS, in test too: the habits of test reach production. Rotate short keys. "
                 "Set the public name of the issuer so that it matches the address applications use.",
                 "Servir l'émetteur en TLS, en test aussi : les habitudes du test arrivent en production. Renouveler les clés courtes. "
                 "Régler le nom public de l'émetteur pour qu'il corresponde à l'adresse utilisée par les applications."),
        "fixBy": {},
        "checks": {"issuer": T("the issuer names itself by the address it is reached at",
                               "l'émetteur se nomme par l'adresse à laquelle on le joint"),
                   "https": T("the issuer is reached over TLS", "l'émetteur est joint en TLS"),
                   "none": T("the issuer does not offer unsigned tokens", "l'émetteur ne propose pas de jetons non signés"),
                   "keys": T("the RSA keys of the issuer have 2048 bits or more", "les clés RSA de l'émetteur font 2048 bits ou plus")},
    },
    "id.oidc.flows": {
        "severity": "medium", "read": ["RFC9700", "RFC7636", "CS-OAUTH", "PS-OAUTH"],
        "title": T("Login flows the issuer offers", "Parcours de connexion offerts par l'émetteur"),
        "goal": T("The issuer offers the protected login flow, and the old ones are known.",
                  "L'émetteur offre le parcours de connexion protégé, et les anciens sont connus."),
        "how": T("The list of flows in the published configuration is read.",
                 "La liste des parcours dans la configuration publiée est lue."),
        "attack": T("Without PKCE, a login code caught on the way is enough to get a token. The implicit flow puts the token "
                    "in the address bar. The password flow gives the password to the application.",
                    "Sans PKCE, un code de connexion intercepté suffit à obtenir un jeton. Le parcours implicite met le jeton "
                    "dans la barre d'adresse. Le parcours par mot de passe donne le mot de passe à l'application."),
        "control": T("Authorization code with PKCE (S256) for every client. Implicit and password flows turned off.",
                     "Code d'autorisation avec PKCE (S256) pour tous les clients. Parcours implicite et par mot de passe désactivés."),
        "fix": T("Require PKCE with S256 on each client. Turn off the implicit and password flows client by client: "
                 "the document says what the issuer can do, each client decides what it allows.",
                 "Exiger PKCE en S256 sur chaque client. Désactiver les parcours implicite et par mot de passe client par client : "
                 "le document dit ce que l'émetteur sait faire, chaque client décide ce qu'il autorise."),
        "limits": T("These two lines are observations. The issuer can offer a flow that no client allows: "
                    "check the clients one by one.",
                    "Ces deux lignes sont des constats. L'émetteur peut offrir un parcours qu'aucun client n'autorise : "
                    "vérifier les clients un par un."),
        "fixBy": {"keycloak": T("Keycloak: on each client, set the code challenge method to S256, and turn off "
                                "Implicit Flow and Direct access grants.",
                                "Keycloak : sur chaque client, régler la méthode de code challenge sur S256, et désactiver "
                                "Implicit Flow et Direct access grants.")},
        "checks": {"pkce": T("the issuer offers PKCE with S256", "l'émetteur offre PKCE en S256"),
                   "implicit": T("the implicit flow is not offered", "le parcours implicite n'est pas offert"),
                   "password": T("the password flow is not offered", "le parcours par mot de passe n'est pas offert")},
    },
    "id.sso.redirect": {
        "severity": "high", "read": ["RFC9700", "PS-OAUTH", "WSTG-ATHZ-05", "CS-OAUTH", "CWE-601"],
        "title": T("Return address after login", "Adresse de retour après connexion"),
        "goal": T("The login returns its result to the registered address only.",
                  "La connexion ne renvoie son résultat qu'à l'adresse enregistrée."),
        "how": T("A login is started with return addresses that look like the real one. No password is typed.",
                 "Une connexion est démarrée avec des adresses de retour qui ressemblent à la vraie. Aucun mot de passe n'est saisi."),
        "attack": T("The login code goes to the return address. If the issuer accepts a look-alike address, "
                    "a link sent to a user delivers their login to another site.",
                    "Le code de connexion part vers l'adresse de retour. Si l'émetteur accepte une adresse ressemblante, "
                    "un lien envoyé à un utilisateur livre sa connexion à un autre site."),
        "control": T("Return addresses are compared exactly with the registered list. No wildcard, no prefix.",
                     "Les adresses de retour sont comparées exactement à la liste enregistrée. Ni joker, ni préfixe."),
        "fix": T("Register full return addresses for each client and remove the wildcards.",
                 "Enregistrer des adresses de retour complètes pour chaque client et retirer les jokers."),
        "limits": T("The declared return address did not lead to a login form, so the look-alike addresses were not judged.",
                    "L'adresse de retour déclarée n'a pas mené à un formulaire de connexion : les adresses ressemblantes n'ont pas été jugées."),
        "fixBy": {"keycloak": T("Keycloak: Valid Redirect URIs of the client, with full addresses and no *.",
                                "Keycloak : Valid Redirect URIs du client, avec des adresses complètes et sans *."),
                  "sso": T("In-house single sign-on: compare the whole address as text, after no rewriting. "
                           "Do not compare with startsWith or a pattern.",
                           "SSO maison : comparer l'adresse entière comme un texte, sans la réécrire avant. "
                           "Ne pas comparer par startsWith ni par motif.")},
        "checks": {"control": T("the declared return address leads to the login form (control)",
                                "l'adresse de retour déclarée mène au formulaire de connexion (témoin)"),
                   "return": T("a return address that only looks like the real one is refused",
                               "une adresse de retour qui ne fait que ressembler à la vraie est refusée")},
    },
    "id.sso.session": {
        "severity": "medium", "read": ["CS-SESSION", "CS-CLICKJACKING", "CWE-1004", "CWE-1021"],
        "title": T("Login page: cookies and framing", "Page de connexion : cookies et encadrement"),
        "goal": T("The login page protects its cookies and cannot be shown inside another site.",
                  "La page de connexion protège ses cookies et ne peut pas être affichée dans un autre site."),
        "how": T("The headers of the login page are read.", "Les en-têtes de la page de connexion sont lus."),
        "attack": T("A login cookie a script can read is stolen by any script injection. A login page shown in a frame "
                    "lets another site make the user click on it.",
                    "Un cookie de connexion lisible par un script est volé par la moindre injection de script. Une page de connexion "
                    "affichée dans un cadre laisse un autre site y faire cliquer l'utilisateur."),
        "control": T("Session cookies carry HttpOnly, Secure and SameSite. The page forbids framing.",
                     "Les cookies de session portent HttpOnly, Secure et SameSite. La page interdit l'encadrement."),
        "fix": T("Set the three flags where the cookie is created. Send X-Frame-Options or a frame-ancestors rule "
                 "on the login pages. A cookie that holds no secret and that the page must read can stay readable: list it.",
                 "Poser les trois attributs là où le cookie est créé. Envoyer X-Frame-Options ou une règle frame-ancestors "
                 "sur les pages de connexion. Un cookie sans secret que la page doit lire peut rester lisible : le lister."),
        "fixBy": {"keycloak": T("Keycloak: the headers of the login pages are set in the realm settings, security defenses.",
                                "Keycloak : les en-têtes des pages de connexion se règlent dans les réglages du realm, défenses de sécurité.")},
        "checks": {"cookies": T("the cookies of the login page carry HttpOnly, Secure and SameSite",
                                "les cookies de la page de connexion portent HttpOnly, Secure et SameSite"),
                   "framing": T("the login page forbids being shown inside another site",
                                "la page de connexion interdit d'être affichée dans un autre site")},
    },
    "id.sso.audience": {
        "severity": "high", "read": ["RFC9700", "RFC8725", "API2", "CWE-345"],
        "title": T("Token of another application", "Jeton d'une autre application"),
        "goal": T("An application refuses a token that was issued for its neighbour.",
                  "Une application refuse un jeton émis pour sa voisine."),
        "how": T("A token issued for another application of the same single sign-on is sent to the protected route.",
                 "Un jeton émis pour une autre application du même SSO est envoyé à la route protégée."),
        "attack": T("With single sign-on, every application trusts the same issuer. Without an audience check, "
                    "the weakest application gives tokens that open all the others.",
                    "Avec un SSO, toutes les applications font confiance au même émetteur. Sans contrôle d'audience, "
                    "l'application la plus faible fournit des jetons qui ouvrent toutes les autres."),
        "control": T("Each application checks that the token names it as audience.",
                     "Chaque application vérifie que le jeton la nomme comme audience."),
        "fix": T("Make the issuer write an audience per application, then make each application refuse any other one.",
                 "Faire écrire par l'émetteur une audience par application, puis faire refuser toute autre audience par chaque application."),
        "fixBy": {"spring": T("Spring: spring.security.oauth2.resourceserver.jwt.audiences, or a JwtClaimValidator on aud.",
                              "Spring : spring.security.oauth2.resourceserver.jwt.audiences, ou un JwtClaimValidator sur aud."),
                  "keycloak": T("Keycloak: an audience mapper on each client.", "Keycloak : un audience mapper sur chaque client."),
                  "apigee": T("Apigee: the <Audience> element of the VerifyJWT policy.",
                              "Apigee : l'élément <Audience> de la politique VerifyJWT.")},
        "checks": {"other-app": T("a token issued for another application is refused",
                                  "un jeton émis pour une autre application est refusé")},
    },
    "id.authz.admin": {
        "severity": "critical", "read": ["API5", "CS-AUTHZ", "WSTG-ATHZ-02", "CWE-285", "CWE-306"],
        "title": T("Administration routes", "Routes d'administration"),
        "goal": T("An administration route answers neither to an anonymous call nor to an ordinary account.",
                  "Une route d'administration ne répond ni à un appel anonyme ni à un compte ordinaire."),
        "how": T("Each declared administration route is read without a token, then with the ordinary test account.",
                 "Chaque route d'administration déclarée est lue sans jeton, puis avec le compte de test ordinaire."),
        "attack": T("Administration pages often sit outside the rules written for the business routes. "
                    "One that answers gives configuration, metrics or control of the application.",
                    "Les pages d'administration sont souvent hors des règles écrites pour les routes métier. "
                    "Celle qui répond livre configuration, métriques ou contrôle de l'application."),
        "control": T("Administration routes need a dedicated role, and are not reachable from the user network.",
                     "Les routes d'administration exigent un rôle dédié, et ne sont pas joignables depuis le réseau des utilisateurs."),
        "fix": T("Put the route behind a role check on the server itself, then close it at the network level. "
                 "A rule on the front server alone is not enough. If the route answers on purpose, as a decoy, "
                 "declare it as a decoy in the target: it will not be opened.",
                 "Mettre la route derrière un contrôle de rôle sur le serveur lui-même, puis la fermer au niveau réseau. "
                 "Une règle sur le serveur frontal seul ne suffit pas. Si la route répond exprès, comme leurre, "
                 "la déclarer comme leurre dans la cible : elle ne sera plus ouverte."),
        "fixBy": {"spring": T("Spring: expose few actuator endpoints (management.endpoints.web.exposure.include) "
                              "and require a role on them.",
                              "Spring : exposer peu de points actuator (management.endpoints.web.exposure.include) "
                              "et exiger un rôle dessus."),
                  "tomcat": T("Tomcat: remove the manager and host-manager applications from a server that does not need them.",
                              "Tomcat : retirer les applications manager et host-manager d'un serveur qui n'en a pas besoin.")},
        "checks": {"anonymous": T("no administration route answers without a token",
                                  "aucune route d'administration ne répond sans jeton"),
                   "user": T("no administration route answers to an ordinary account",
                             "aucune route d'administration ne répond à un compte ordinaire")},
    },
}

LAYERS = {"survey": T("Survey", "Reconnaissance"),
          "identity": T("Identity and login", "Identité et connexion"),
          "server": T("Servers", "Serveurs")}

groups = {tag: {**group, "family": "access", "layer": "identity"} for tag, group in GROUPS.items()}
groups.update({tag: {**group, "family": "survey", "layer": "survey"} for tag, group in SURVEY.items()})
groups.update({tag: {**group, "family": "hardening", "layer": "server"} for tag, group in SERVERS.items()})

out = {"about": "Texts of the checks played on a declared target. Written by build_guide.py: do not edit by hand.",
       "layers": LAYERS,
       "groups": groups,
       "references": {key: {"title": title, "url": url} for key, (title, url) in REFERENCES.items()}}
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "guide.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, indent=1, ensure_ascii=False)
    f.write("\n")
print(f"guide.json: {len(groups)} groups, {sum(len(g['checks']) for g in groups.values())} checks, {len(REFERENCES)} references")
