package com.authsystem.authentication.service;

import org.springframework.stereotype.Service;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import javax.imageio.ImageIO;

@Service
public class CaptchaService {
    private record Challenge(String answer, Instant expiresAt) {}
    private final Map<String, Challenge> challenges = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private static final String CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";

    public Map<String, String> createChallenge() {
        cleanup();
        String answer = randomText(6);
        String id = UUID.randomUUID().toString();
        challenges.put(id, new Challenge(answer, Instant.now().plusSeconds(300)));
        return Map.of("captchaId", id, "imageBase64", render(answer));
    }

    public boolean consume(String id, String submitted) {
        Challenge challenge = challenges.remove(id);
        return challenge != null
                && challenge.expiresAt().isAfter(Instant.now())
                && challenge.answer().equals(submitted == null ? "" : submitted.trim());
    }

    private String randomText(int length) {
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < length; i++) result.append(CHARS.charAt(random.nextInt(CHARS.length())));
        return result.toString();
    }

    private String render(String text) {
        try {
            BufferedImage image = new BufferedImage(190, 64, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = image.createGraphics();
            g.setColor(new Color(239, 244, 255));
            g.fillRect(0, 0, 190, 64);
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            for (int i = 0; i < 9; i++) {
                g.setColor(new Color(150, 170, 210));
                g.drawLine(random.nextInt(190), random.nextInt(64), random.nextInt(190), random.nextInt(64));
            }
            g.setFont(new Font("SansSerif", Font.BOLD, 29));
            for (int i = 0; i < text.length(); i++) {
                g.setColor(new Color(random.nextInt(70), random.nextInt(70), 120 + random.nextInt(100)));
                g.rotate((random.nextDouble() - 0.5) * 0.24, 17 + i * 29, 43);
                g.drawString(String.valueOf(text.charAt(i)), 12 + i * 29, 44);
                g.rotate(0, 17 + i * 29, 43);
            }
            g.dispose();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ImageIO.write(image, "png", out);
            return Base64.getEncoder().encodeToString(out.toByteArray());
        } catch (Exception ex) {
            throw new IllegalStateException("Could not generate CAPTCHA", ex);
        }
    }

    private void cleanup() {
        Instant now = Instant.now();
        challenges.entrySet().removeIf(e -> !e.getValue().expiresAt().isAfter(now));
    }
}
