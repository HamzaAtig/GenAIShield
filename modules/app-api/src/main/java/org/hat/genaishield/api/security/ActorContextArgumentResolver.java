package org.hat.genaishield.api.security;

import org.hat.genaishield.core.domain.ActorContext;
import org.springframework.core.MethodParameter;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

/** Gives controllers the verified caller. There is no default identity. */
public class ActorContextArgumentResolver implements HandlerMethodArgumentResolver {

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return parameter.getParameterType() == ActorContext.class;
    }

    @Override
    public ActorContext resolveArgument(MethodParameter parameter, ModelAndViewContainer mav,
                                        NativeWebRequest request, WebDataBinderFactory binder) {
        if (SecurityContextHolder.getContext().getAuthentication() instanceof JwtAuthenticationToken t) {
            return TokenActor.from(t.getToken());
        }
        throw new AuthenticationCredentialsNotFoundException("No verified token");
    }
}
