package poc;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static io.restassured.RestAssured.given;

import java.util.Set;

import org.junit.jupiter.api.Test;

import com.github.tomakehurst.wiremock.WireMockServer;

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.oidc.server.OidcWireMock;
import io.quarkus.test.oidc.server.OidcWiremockTestResource;

@QuarkusTest
@QuarkusTestResource(OidcWiremockTestResource.class)
public class MetricsPocTest {

    @OidcWireMock
    WireMockServer server;

    @Test
    public void test() {
        server.stubFor(post("/auth/realms/quarkus/broken-token")
                .willReturn(aResponse().withStatus(503).withFixedDelay(300)));

        String jwt = OidcWiremockTestResource.getAccessToken("alice", Set.of("user"));
        for (int i = 0; i < 3; i++) {
            given().auth().oauth2(jwt).get("/api").then().statusCode(200);
            given().auth().oauth2("alice").get("/api").then().statusCode(200); // opaque -> introspection
            given().auth().oauth2("alice").get("/ui/api").then().statusCode(200); // userinfo
            given().auth().oauth2("expired").get("/api").then().statusCode(401);
            given().auth().oauth2(jwt).get("/dyn/api").then().statusCode(200);
            given().auth().oauth2("alice").get("/dyn/api").then().statusCode(200);
        }
        System.out.println("good: " + given().get("/client/good").asString());
        System.out.println("down: " + given().get("/client/down").asString());
        System.out.println("broken: " + given().get("/client/broken").asString());
        server.stubFor(post("/auth/realms/quarkus/slow-token")
                .willReturn(aResponse().withStatus(200).withFixedDelay(3000).withBody("{\"access_token\":\"a\"}")));
        for (String id : new String[] { "good", "down", "broken", "slow" }) {
            System.out.println("dynclient " + id + ": " + given().get("/dynclient/" + id).asString());
        }

        String metrics = given().get("/q/metrics").asString();
        System.out.println("=== METRICS BEGIN ===");
        metrics.lines()
                .filter(l -> !l.startsWith("#"))
                .filter(l -> l.contains("http_client") || l.contains("clientName") || l.startsWith("oidc_provider"))
                .filter(l -> !l.contains("_bucket") && !l.startsWith("oidc_bytes") && !l.startsWith("oidc_connections"))
                .forEach(System.out::println);
        System.out.println("=== METRICS END ===");
        System.out.println("=== METRIC NAMES: " + metrics.lines().filter(l -> l.startsWith("# TYPE"))
                .map(l -> l.split(" ")[2]).filter(n -> n.startsWith("http")).toList());
    }
}
