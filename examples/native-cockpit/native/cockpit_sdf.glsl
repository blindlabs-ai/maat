#version 300 es
precision highp float;
uniform vec2 u_res;
uniform vec4 u_ssm;
out vec4 fragColor;

float sat(float x) { return min(max(x, 0.0), 1.0); }

float sdBox(vec2 p, vec2 b, float r) {
    vec2 q = abs(p) - b + vec2(r);
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}

void main() {
    vec2 uv = (gl_FragCoord.xy - 0.5 * u_res) / max(min(u_res.x, u_res.y), 1.0);
    float op = sat(u_ssm.x);
    float ov = u_ssm.y;
    float hp = sat(u_ssm.z);
    float hv = u_ssm.w;

    vec3 bg = vec3(0.0353, 0.0431, 0.0627);
    vec3 ok = vec3(0.0000, 0.8784, 0.5412);
    vec3 wn = vec3(0.9608, 0.6196, 0.0431);
    vec3 id = vec3(0.3882, 0.4000, 0.9451);
    vec3 tint = mix(mix(id, wn, sat(op * 1.5)), ok, sat((op - 0.5) * 2.0));

    float a1 = exp(-3.4 * dot(uv - vec2(-0.24, 0.30), uv - vec2(-0.24, 0.30)));
    float a2 = exp(-2.9 * dot(uv - vec2(0.26, 0.16), uv - vec2(0.26, 0.16)));
    float a3 = exp(-2.6 * dot(uv - vec2(0.0, -0.34), uv - vec2(0.0, -0.34)));
    vec3 col = bg + tint * (0.19 * a1 + 0.14 * a2) + id * (0.11 * a3);

    vec2 cp = uv - vec2(0.0, -0.02);
    float card = sdBox(cp, vec2(0.39, 0.54), 0.055);
    float cardMask = 1.0 - smoothstep(-0.004, 0.004, card);
    float rim = exp(-abs(card) * 240.0) * (0.35 + 0.65 * sat(cp.y * 2.1 + 0.55));
    col = mix(col, col * 1.28 + vec3(0.03, 0.04, 0.06), cardMask * 0.72);
    col += vec3(0.88, 0.94, 1.0) * rim * 0.34;

    vec2 op0 = uv - vec2(0.0, 0.12);
    float rad = 0.145 + 0.022 * op + 0.006 * sat(abs(ov));
    float dOrb = length(op0) - rad;
    float orbFill = 1.0 - smoothstep(-0.004, 0.004, dOrb);
    float orbGlow = exp(-max(dOrb, 0.0) * 14.0) * (0.35 + 0.65 * op);
    float orbRim = exp(-abs(dOrb) * 180.0);

    float hRad = rad + 0.035 + 0.11 * fract(hp * 1.35 + 0.12 * abs(hv));
    float halo = exp(-abs(length(op0) - hRad) * 95.0) * (0.18 + 0.55 * hp);

    col += tint * (orbGlow * 0.65 + halo * 0.75);
    col = mix(col, mix(vec3(0.08, 0.11, 0.17), tint, 0.35 + 0.45 * op), orbFill);
    col += mix(vec3(0.85, 0.92, 1.0), tint, 0.55) * orbRim * 0.62;
    fragColor = vec4(col, 1.0);
}
