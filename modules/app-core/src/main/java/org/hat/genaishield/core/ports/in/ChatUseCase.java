package org.hat.genaishield.core.ports.in;

import org.hat.genaishield.core.domain.SafeIdentifier;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.AiProviderId;
import org.hat.genaishield.core.domain.DocumentRef;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

public interface ChatUseCase {

    ChatResult chat(ActorContext actor, ChatCommand command);

    /**
     * Stream the answer. The same input checks run first, so a blocked prompt streams nothing but
     * a refusal. Nothing reaches the sink before the answer has passed the same output checks as
     * {@link #chat}.
     *
     * <p>The default adapts {@link #chat} into a single delta, so an implementation that does not
     * stream still works through this method.
     */
    default void chatStream(ActorContext actor, ChatCommand command, ChatStream sink) {
        ChatResult result = chat(actor, command);
        sink.onDelta(result.answer());
        sink.onComplete(result.citations());
    }

    /** Sink for a streamed answer. Exactly one of onComplete or onRefusal ends the stream. */
    interface ChatStream {
        void onDelta(String text);

        void onComplete(List<Citation> citations);

        void onRefusal(String message);
    }

    final class ChatCommand {
        private final String sessionId;
        private final String question;
        private final AiProviderId provider;
        private final Optional<DocumentRef> restrictToDocument;

        public ChatCommand(String sessionId, String question, AiProviderId provider, DocumentRef restrictToDocument) {
            // Written to the audit log as given, so it must be a plain identifier: no free text,
            // no personal data, no unbounded length.
            this.sessionId = requireNonBlank(sessionId, "sessionId");
            if (!SafeIdentifier.isSafe(this.sessionId)) {
                throw new IllegalArgumentException(
                        "sessionId must be a plain identifier: letters, digits, '.', '_' or '-', 128 characters at most");
            }
            this.question = requireNonBlank(question, "question");
            this.provider = Objects.requireNonNull(provider, "provider");
            this.restrictToDocument = Optional.ofNullable(restrictToDocument);
        }

        public String sessionId() {
            return sessionId;
        }

        public String question() {
            return question;
        }

        public AiProviderId provider() {
            return provider;
        }

        public Optional<DocumentRef> restrictToDocument() {
            return restrictToDocument;
        }

        private static String requireNonBlank(String v, String name) {
            if (v == null || v.isBlank()) throw new IllegalArgumentException(name + " must be non-blank");
            return v;
        }
    }

    final class ChatResult {
        private final String answer;
        private final List<Citation> citations;

        public ChatResult(String answer, List<Citation> citations) {
            this.answer = requireNonBlank(answer, "answer");
            this.citations = List.copyOf(citations == null ? List.of() : citations);
        }

        public String answer() {
            return answer;
        }

        public List<Citation> citations() {
            return citations;
        }

        private static String requireNonBlank(String v, String name) {
            if (v == null || v.isBlank()) throw new IllegalArgumentException(name + " must be non-blank");
            return v;
        }
    }

    final class Citation {
        private final String documentId;
        private final String chunkId;
        private final double score;

        public Citation(String documentId, String chunkId, double score) {
            this.documentId = requireNonBlank(documentId, "documentId");
            this.chunkId = requireNonBlank(chunkId, "chunkId");
            this.score = score;
        }

        public String documentId() {
            return documentId;
        }

        public String chunkId() {
            return chunkId;
        }

        public double score() {
            return score;
        }

        private static String requireNonBlank(String v, String name) {
            if (v == null || v.isBlank()) throw new IllegalArgumentException(name + " must be non-blank");
            return v;
        }
    }
}
