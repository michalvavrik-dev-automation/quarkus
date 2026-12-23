package io.quarkus.oidc.client;

import java.util.Map;
import java.util.Optional;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;

import io.quarkus.oidc.client.runtime.AbstractTokensProducer;
import io.smallrye.mutiny.Uni;
import io.vertx.ext.web.RoutingContext;

@Path("/client-with-scope")
public class OidcClientWithScopeResource {

    @Inject
    ManyTokenCacheEntriesProducer manyTokenCacheEntriesProducer;

    @Inject
    SingleTokenCacheEntryProducer singleTokenCacheEntryProducer;

    @GET
    @Path("many-token-cache-entries")
    public Uni<String> tokenWithManyTokenCacheEntries() {
        return manyTokenCacheEntriesProducer.getTokens().onItem().transform(Tokens::getAccessToken);
    }

    @GET
    @Path("single-token-cache-entry")
    public Uni<String> tokenWithSingleTokenCacheEntry() {
        return singleTokenCacheEntryProducer.getTokens().onItem().transform(Tokens::getAccessToken);
    }

    abstract static class ScopeTokensProducer extends AbstractTokensProducer {

        @Inject
        RoutingContext routingContext;

        @Override
        protected Map<String, String> additionalParameters() {
            return Map.of("scope", routingContext.queryParam("scope").get(0));
        }
    }

    @Singleton
    static class ManyTokenCacheEntriesProducer extends ScopeTokensProducer {

        @Override
        protected Optional<String> clientId() {
            return Optional.of("scopes-as-additional-params");
        }
    }

    @Singleton
    static class SingleTokenCacheEntryProducer extends ScopeTokensProducer {

        @Override
        protected Optional<String> clientId() {
            return Optional.of("single-token-cache-entry");
        }
    }
}
