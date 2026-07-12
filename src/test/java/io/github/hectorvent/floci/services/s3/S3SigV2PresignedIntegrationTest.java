package io.github.hectorvent.floci.services.s3;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
@TestProfile(S3SigV2PresignedIntegrationTest.S3AuthProfile.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class S3SigV2PresignedIntegrationTest {

    private static final String BUCKET = "sigv2-test-bucket";
    private static final String KEY = "sigv2-test.txt";
    private static final String CONTENT = "sigv2 test body";
    private static final String ACCESS_KEY_ID = "test";
    private static final String SECRET_KEY = "test";
    private static final String EXPIRES = String.valueOf(Instant.now().getEpochSecond() + 3600);

    @Test
    @Order(1)
    void createBucketAndObject() {
        given().when().put("/" + BUCKET).then().statusCode(200);

        given()
            .body(CONTENT)
        .when()
            .put("/" + BUCKET + "/" + KEY)
        .then()
            .statusCode(200);
    }

    @Test
    @Order(2)
    void validSigV2PresignedUrl_returns200() {
        var path = "/" + BUCKET + "/" + KEY;
        var signature = sigV2Signature("GET", path, EXPIRES, SECRET_KEY);
        given()
            .queryParam("AWSAccessKeyId", ACCESS_KEY_ID)
            .queryParam("Signature", signature)
            .queryParam("Expires", EXPIRES)
        .when()
            .get(path)
        .then()
            .statusCode(200)
            .body(equalTo(CONTENT));
    }

    @Test
    @Order(3)
    void tamperedSignature_returns403() {
        var path = "/" + BUCKET + "/" + KEY;
        var signature = sigV2Signature("GET", path, EXPIRES, SECRET_KEY);
        var tampered = signature.substring(0, signature.length() - 1) + "0";
        given()
            .queryParam("AWSAccessKeyId", ACCESS_KEY_ID)
            .queryParam("Signature", tampered)
            .queryParam("Expires", EXPIRES)
        .when()
            .get(path)
        .then()
            .statusCode(403)
            .body(containsString("SignatureDoesNotMatch"));
    }

    @Test
    @Order(4)
    void tamperedPath_returns403() {
        var path = "/" + BUCKET + "/" + KEY;
        var signature = sigV2Signature("GET", path, EXPIRES, SECRET_KEY);
        given()
            .queryParam("AWSAccessKeyId", ACCESS_KEY_ID)
            .queryParam("Signature", signature)
            .queryParam("Expires", EXPIRES)
        .when()
            .get("/" + BUCKET + "/other-key.txt")
        .then()
            .statusCode(403)
            .body(containsString("SignatureDoesNotMatch"));
    }

    @Test
    @Order(5)
    void badAccessKeyId_returns403() {
        var path = "/" + BUCKET + "/" + KEY;
        var signature = sigV2Signature("GET", path, EXPIRES, "bad-secret");
        given()
            .queryParam("AWSAccessKeyId", "bad-key")
            .queryParam("Signature", signature)
            .queryParam("Expires", EXPIRES)
        .when()
            .get(path)
        .then()
            .statusCode(403)
            .body(containsString("InvalidAccessKeyId"));
    }

    @Test
    @Order(6)
    void expiredSigV2PresignedUrl_returns403() {
        var path = "/" + BUCKET + "/" + KEY;
        var pastExpires = String.valueOf(Instant.now().getEpochSecond() - 100);
        var signature = sigV2Signature("GET", path, pastExpires, SECRET_KEY);
        given()
            .queryParam("AWSAccessKeyId", ACCESS_KEY_ID)
            .queryParam("Signature", signature)
            .queryParam("Expires", pastExpires)
        .when()
            .get(path)
        .then()
            .statusCode(403)
            .body(containsString("Request has expired"));
    }

    private static String sigV2Signature(String method, String path, String expires, String secretKey) {
        try {
            var stringToSign = method + "\n"
                    + "\n"   // Content-MD5
                    + "\n"   // Content-Type
                    + expires + "\n"
                    + path;
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secretKey.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
            var hash = mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static final class S3AuthProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci.services.s3.enforce-auth", "true");
        }
    }
}
