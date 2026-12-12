package poc;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static io.restassured.RestAssured.given;

import java.util.Set;

import jakarta.inject.Inject;

import org.junit.jupiter.api.Test;

import com.github.tomakehurst.wiremock.WireMockServer;

import io.opentelemetry.sdk.testing.exporter.InMemoryMetricExporter;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.oidc.server.OidcWireMock;
import io.quarkus.test.oidc.server.OidcWiremockTestResource;

@QuarkusTest
@QuarkusTestResource(OidcWiremockTestResource.class)
public class MetricsPocTest {

    @OidcWireMock
    WireMockServer server;

    @Inject
    InMemorySpanExporter spans;

    @Inject
    InMemoryMetricExporter metrics;

    @Test
    public void test() throws Exception {
        server.stubFor(post("/auth/realms/quarkus/broken-token")
                .willReturn(aResponse().withStatus(503).withFixedDelay(300)));
        given().auth().oauth2("alice").get("/api").then().statusCode(200); // opaque -> introspection
        given().auth().oauth2("alice").get("/ui/api").then().statusCode(200); // userinfo
        System.out.println("good: " + given().get("/client/good").asString());
        System.out.println("down: " + given().get("/client/down").asString());
        System.out.println("broken: " + given().get("/client/broken").asString());
        Thread.sleep(1500);
        System.out.println("=== SPANS BEGIN ===");
        spans.getFinishedSpanItems().forEach(s -> System.out.println(s.getKind() + " name=" + s.getName()
                + " trace=" + s.getTraceId().substring(0, 8) + " parent=" + s.getParentSpanId().substring(0, 4)
                + " status=" + s.getStatus().getStatusCode()
                + " attrs=" + s.getAttributes().asMap().entrySet().stream()
                        .filter(e -> e.getKey().getKey().startsWith("url") || e.getKey().getKey().startsWith("http")
                                || e.getKey().getKey().startsWith("error"))
                        .map(e -> e.getKey().getKey() + "=" + e.getValue()).toList()
                + " events=" + s.getEvents().stream().map(e -> e.getName()).toList()));
        System.out.println("=== SPANS END ===");
        System.out.println("=== OTEL METRICS BEGIN ===");
        metrics.getFinishedMetricItems().stream().map(m -> m.getName()).distinct().sorted().forEach(System.out::println);
        metrics.getFinishedMetricItems().stream().filter(m -> m.getName().startsWith("oidc"))
                .reduce((a, b) -> b).ifPresent(m -> m.getHistogramData().getPoints()
                        .forEach(p -> System.out.println(p.getAttributes() + " count=" + p.getCount())));
        System.out.println("=== OTEL METRICS END ===");
    }
}
