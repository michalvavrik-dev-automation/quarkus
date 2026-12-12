package io.quarkus.oidc.common.runtime.metrics;

import io.quarkus.oidc.common.OidcEndpoint;
import io.smallrye.mutiny.Uni;
import io.vertx.mutiny.core.buffer.Buffer;
import io.vertx.mutiny.ext.web.client.HttpResponse;

/**
 * POC: observes requests sent to the OIDC provider.
 */
public interface OidcRequestMetrics {

    Uni<HttpResponse<Buffer>> observe(OidcEndpoint.Type endpoint, Uni<HttpResponse<Buffer>> send);

    static OidcRequestMetrics create(String component, String name) {
        try {
            Class.forName("io.micrometer.core.instrument.MeterRegistry", false,
                    Thread.currentThread().getContextClassLoader());
        } catch (ClassNotFoundException e) {
            return null;
        }
        return MicrometerOidcRequestMetrics.create(component, name);
    }
}
