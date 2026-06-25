package com.session19_bai2;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

public class InsecureTokenService {

    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private Key getSigningKey() {
        String secretKey = System.getenv("JWT_SECRET_KEY");
        if (secretKey == null || secretKey.isEmpty()) {
            throw new IllegalStateException("JWT_SECRET_KEY environment variable is not set");
        }
        if (secretKey.getBytes().length < 32) {
            throw new IllegalStateException("JWT_SECRET_KEY must be at least 32 bytes (256 bits) for HS256");
        }
        return Keys.hmacShaKeyFor(secretKey.getBytes());
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(getSigningKey()).build().parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            System.out.println("[SECURITY WARNING] Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        InsecureTokenService service = new InsecureTokenService();
        String username = "testUser";

        String validToken = service.generateAccessToken(username);
        System.out.println("Valid Token: " + validToken);
        System.out.println("Valid Token status: " + service.validateToken(validToken));

        System.out.println("\n--- Attacker attempts ---");
        String attackerSecretKey = "AnEasilyGuessedKeyThatIsDifferentFromReal!!";
        Key attackerKey = Keys.hmacShaKeyFor(attackerSecretKey.getBytes());
        String forgedToken = Jwts.builder()
                .setSubject("admin")
                .setIssuedAt(new Date())
                .setExpiration(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
                .signWith(attackerKey, SignatureAlgorithm.HS256)
                .compact();
        System.out.println("Forged Admin Token: " + forgedToken);
        System.out.println("Validation of Forged Token: " + service.validateToken(forgedToken));

        System.out.println("\n--- Token expiration test ---");
        System.out.println("Waiting for token to expire (simulating 15 minutes with Thread.sleep)...");
        Thread.sleep(15 * 60 * 1000);
        System.out.println("Token status after 15 minutes: " + service.validateToken(validToken));
    }
}
