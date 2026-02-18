export async function analyzeWebsite(url) {
    const response = await fetch(url);
    const headers = response.headers;
    const facts = {
        url,
        https: url.startsWith("https:"),
        strictTransportSecurity: headers.has("strict-transport-security"),
        contentSecurityPolicy: headers.has("content-security-policy"),
        xFrameOptions: headers.has("x-frame-options"),
        server: headers.get("server") ?? null,
    };
    const collectedAt = new Date().toISOString();
    return {
        integrationType: "website",
        targetId: url,
        collectedAt,
        data: { kind: "website", facts },
    };
}
