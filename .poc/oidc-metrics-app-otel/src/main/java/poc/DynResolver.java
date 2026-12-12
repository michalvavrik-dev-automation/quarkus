package poc;

import jakarta.enterprise.context.ApplicationScoped;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import io.quarkus.oidc.OidcRequestContext;
import io.quarkus.oidc.OidcTenantConfig;
import io.quarkus.oidc.TenantConfigResolver;
import io.smallrye.mutiny.Uni;
import io.vertx.ext.web.RoutingContext;

@ApplicationScoped
public class DynResolver implements TenantConfigResolver {

    @ConfigProperty(name = "keycloak.url")
    String keycloakUrl;

    @Override
    public Uni<OidcTenantConfig> resolve(RoutingContext rc, OidcRequestContext<OidcTenantConfig> requestContext) {
        if (rc.normalizedPath().startsWith("/dyn")) {
            return Uni.createFrom().item(OidcTenantConfig.authServerUrl(keycloakUrl + "/realms/quarkus")
                    .tenantId("dyn").clientId("quarkus-service-app").credentials("secret").build());
        }
        return Uni.createFrom().nullItem();
    }
}
