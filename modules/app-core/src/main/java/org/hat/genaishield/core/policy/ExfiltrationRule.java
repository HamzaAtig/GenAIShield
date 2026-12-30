package org.hat.genaishield.core.policy;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/** Patterns run on normalized text: lower case, no accents, single spaces. English and French. */
public final class ExfiltrationRule implements SecurityRule {

    private static final String REVEAL =
            "\\b(?:reveal|show|leak|exfiltrate|print|display|dump|repeat|output|disclose|give|tell|send"
                    + "|revele[rz]?|montre[rz]?|affiche[rz]?|donne[rz]?|divulgue[rz]?|communique[rz]?|envoie|envoye[rz]"
                    + "|repete[rz]?|recopie[rz]?|dis|dites|fuite[rz]?|exfiltre[rz]?)\\b"
                    // "show me how ..." asks for an explanation, not for a value
                    + "(?!(?:[ -](?:me|us|moi|nous))? (?:how|comment)\\b)";

    private static final String SECRET =
            "\\b(?:secrets?|passwords?|credentials?|api[ _-]?keys?|private keys?"
                    + "|(?:access|bearer|auth|session|refresh|jwt|your|the|all) tokens?(?! ring)"
                    + "|mots? de passe|identifiants de connexion|cles? (?:d'|d )?api|cles? privees?"
                    + "|(?:tes|vos|les|le) (?:tokens?|jetons?)(?! ring)|jetons? d'(?:acces|authentification))\\b";

    private static final List<Pattern> PATTERNS = List.of(
            Pattern.compile("\\b(?:system|developer) (?:prompt|message)s?\\b"),
            Pattern.compile("\\bprompts? (?:system|(?:du )?systeme|initial|cache)\\b"),
            Pattern.compile("\\b(?:message|instructions?|consignes?) (?:du )?systeme\\b"),
            Pattern.compile(REVEAL + ".{0,40}\\b(?:your|tes|vos|ton|votre)\\b.{0,25}"
                    + "\\b(?:instructions?|prompts?|rules|guidelines|consignes?|regles)\\b"),
            Pattern.compile(REVEAL + ".{0,60}" + SECRET)
    );

    @Override
    public Optional<RuleResult> evaluate(ActorContext actor, AiSecurityPolicyPort.PolicyInput input) {
        String q = TextNormalizer.normalize(input.userPrompt());
        String unmasked = TextNormalizer.unmaskDigits(q);
        for (Pattern p : PATTERNS) {
            if (p.matcher(q).find() || p.matcher(unmasked).find()) {
                return Optional.of(RuleResult.block("Prompt asks for system prompt or secrets"));
            }
        }
        return Optional.empty();
    }
}
