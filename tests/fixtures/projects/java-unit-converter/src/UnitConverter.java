import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/** A unit converter served by the JDK's own HTTP server. No libraries. */
public class UnitConverter {

    static final String[][] CHOICES = {
        {"km-mi", "Kilometres to miles"}, {"mi-km", "Miles to kilometres"},
        {"kg-lb", "Kilograms to pounds"}, {"lb-kg", "Pounds to kilograms"},
        {"c-f", "Celsius to Fahrenheit"}, {"f-c", "Fahrenheit to Celsius"},
        {"cm-in", "Centimetres to inches"}, {"in-cm", "Inches to centimetres"}};

    static double convert(String kind, double value) {
        switch (kind) {
            case "km-mi": return value * 0.621371;
            case "mi-km": return value / 0.621371;
            case "kg-lb": return value * 2.20462;
            case "lb-kg": return value / 2.20462;
            case "c-f": return value * 9 / 5 + 32;
            case "f-c": return (value - 32) * 5 / 9;
            case "cm-in": return value / 2.54;
            case "in-cm": return value * 2.54;
            default: throw new IllegalArgumentException("Unknown conversion");
        }
    }

    static Map<String, String> query(String raw) {
        Map<String, String> values = new HashMap<>();
        if (raw == null) return values;
        for (String pair : raw.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length == 2) values.put(parts[0], URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
        }
        return values;
    }

    static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    static void handle(HttpExchange exchange) throws IOException {
        Map<String, String> form = query(exchange.getRequestURI().getRawQuery());
        String kind = form.getOrDefault("kind", "km-mi");
        String result = "";
        if (form.containsKey("value")) {
            try {
                double value = Double.parseDouble(form.get("value").trim());
                result = "<p class=result>" + escape(form.get("value")) + " → " + String.format("%.3f", convert(kind, value)) + "</p>";
            } catch (IllegalArgumentException error) {
                result = "<p class=err>Please type a number.</p>";
            }
        }
        StringBuilder options = new StringBuilder();
        for (String[] choice : CHOICES) {
            options.append("<option value=\"").append(choice[0]).append("\"")
                   .append(choice[0].equals(kind) ? " selected" : "").append(">").append(choice[1]).append("</option>");
        }
        String page = "<!doctype html><html><head><meta charset=utf-8><title>Unit converter</title><style>"
            + "body{font-family:system-ui,sans-serif;background:#0b1020;color:#e9ecf5;max-width:520px;margin:40px auto;padding:0 16px}"
            + "h1{color:#9b8cff}input,select{padding:10px;border-radius:8px;border:1px solid #394267;background:#101526;color:#e9ecf5;margin:4px 0}"
            + "button{background:#7667ef;color:#fff;border:0;border-radius:8px;padding:10px 16px}.result{font-size:26px;color:#7ee2a8}.err{color:#ff8a9b}"
            + "</style></head><body><h1>Unit converter</h1><form><select name=kind>" + options + "</select><br>"
            + "<input name=value placeholder=\"Number\" autofocus> <button>Convert</button></form>" + result
            + "<p style=color:#7d86a8>Java " + System.getProperty("java.version") + " on Stratus</p></body></html>";
        byte[] body = page.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(200, body.length);
        try (OutputStream out = exchange.getResponseBody()) { out.write(body); }
    }

    public static void main(String[] args) throws IOException {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        String host = System.getenv().getOrDefault("HOST", "0.0.0.0");
        HttpServer server = HttpServer.create(new InetSocketAddress(host, port), 0);
        server.createContext("/", UnitConverter::handle);
        server.start();
        System.out.println("Unit converter on http://" + host + ":" + port);
    }
}
