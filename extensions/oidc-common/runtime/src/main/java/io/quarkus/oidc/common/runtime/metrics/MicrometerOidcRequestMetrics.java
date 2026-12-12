package io.quarkus.oidc.common.runtime.metrics;

import java.util.function.Supplier;

import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.Tags;
import io.micrometer.core.instrument.Timer;
import io.quarkus.oidc.common.OidcEndpoint;
import io.smallrye.mutiny.Uni;
import io.vertx.mutiny.core.buffer.Buffer;
import io.vertx.mutiny.ext.web.client.HttpResponse;

final class MicrometerOidcRequestMetrics implements OidcRequestMetrics {

    private final Tags ownerTags;
    private final Meter.MeterProvider<Timer> timer;

    private MicrometerOidcRequestMetrics(String component, String name) {
        this.ownerTags = Tags.of("component", component, "name", name);
        this.timer = Timer.builder("oidc.provider.requests")
                .description("Requests sent to the OIDC provider")
                .withRegistry(Metrics.globalRegistry);
    }

    static OidcRequestMetrics create(String component, String name) {
        return new MicrometerOidcRequestMetrics(component, name);
    }

    @Override
    public Uni<HttpResponse<Buffer>> observe(OidcEndpoint.Type endpoint, Uni<HttpResponse<Buffer>> send) {
        String endpointTag = endpoint.name().toLowerCase();
        return Uni.createFrom().deferred(new Supplier<Uni<? extends HttpResponse<Buffer>>>() {
            @Override
            public Uni<? extends HttpResponse<Buffer>> get() {
                Timer.Sample sample = Timer.start();
                return send.onItemOrFailure().invoke((resp, failure) -> {
                    final String status;
                    final String outcome;
                    final String error;
                    if (failure != null) {
                        status = "none";
                        outcome = "failure";
                        error = failure.getClass().getSimpleName();
                    } else {
                        int code = resp.statusCode();
                        status = Integer.toString(code);
                        outcome = code < 400 ? "success" : code < 500 ? "client_error" : "server_error";
                        error = "none";
                    }
                    sample.stop(timer.withTags(ownerTags.and("endpoint", endpointTag, "status", status, "outcome", outcome,
                            "error", error)));
                });
            }
        });
    }
}
