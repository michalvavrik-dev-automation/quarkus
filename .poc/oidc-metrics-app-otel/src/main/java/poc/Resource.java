package poc;

import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;

import io.quarkus.oidc.client.OidcClients;
import io.quarkus.security.Authenticated;
import io.quarkus.security.identity.SecurityIdentity;
import io.smallrye.mutiny.Uni;

@Path("/")
public class Resource {

    @Inject
    SecurityIdentity identity;

    @Inject
    OidcClients clients;

    @Authenticated
    @GET
    @Path("api")
    public String api() {
        return identity.getPrincipal().getName();
    }

    @Authenticated
    @GET
    @Path("ui/api")
    public String ui() {
        return identity.getPrincipal().getName();
    }

    @Authenticated
    @GET
    @Path("dyn/api")
    public String dyn() {
        return identity.getPrincipal().getName();
    }

    @org.eclipse.microprofile.config.inject.ConfigProperty(name = "keycloak.url")
    String keycloakUrl;

    @GET
    @Path("dynclient/{id}")
    public Uni<String> dynClient(@PathParam("id") String id) {
        String tokenPath = "down".equals(id) ? "http://localhost:1/token"
                : "broken".equals(id) ? keycloakUrl + "/realms/quarkus/broken-token"
                        : "slow".equals(id) ? keycloakUrl + "/realms/quarkus/slow-token" : keycloakUrl + "/realms/quarkus/token";
        var cfg = io.quarkus.oidc.client.runtime.OidcClientConfig.builder().id("dyn-" + id).discoveryEnabled(false)
                .tokenPath(tokenPath).clientId("quarkus-service-app").credentials("secret")
                .grant(io.quarkus.oidc.client.runtime.OidcClientConfig.Grant.Type.CLIENT)
                .connectionTimeout(java.time.Duration.ofSeconds(1))
                .build();
        return clients.newClient(cfg).flatMap(c -> c.getTokens())
                .map(t -> "ok")
                .onFailure().recoverWithItem(t -> "failed: " + t.getClass().getSimpleName() + " " + t.getMessage());
    }

    @GET
    @Path("client/{id}")
    public Uni<String> client(@PathParam("id") String id) {
        return clients.getClient(id).getTokens()
                .map(t -> "ok")
                .onFailure().recoverWithItem(t -> { if (t instanceof NullPointerException) t.printStackTrace(); return "failed: " + t.getClass().getSimpleName(); });
    }
}
