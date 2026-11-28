struct Uniforms {
    u_res: vec2<f32>,
    _pad: vec2<f32>,
    u_ssm: vec4<f32>,
};
@group(0) @binding(0) var<uniform> uni: Uniforms;

fn sat(x: f32) -> f32 { return min(max(x, 0.0), 1.0); }

fn sd_box(p: vec2<f32>, b: vec2<f32>, r: f32) -> f32 {
    let q = abs(p) - b + vec2<f32>(r, r);
    return length(max(q, vec2<f32>(0.0, 0.0))) + min(max(q.x, q.y), 0.0) - r;
}

@fragment
fn fs_main(@builtin(position) pos: vec4<f32>) -> @location(0) vec4<f32> {
    let res = uni.u_res;
    let uv = (pos.xy - 0.5 * res) / max(min(res.x, res.y), 1.0);
    let op = sat(uni.u_ssm.x);
    let ov = uni.u_ssm.y;
    let hp = sat(uni.u_ssm.z);
    let hv = uni.u_ssm.w;

    let bg = vec3<f32>(0.0353, 0.0431, 0.0627);
    let ok = vec3<f32>(0.0000, 0.8784, 0.5412);
    let wn = vec3<f32>(0.9608, 0.6196, 0.0431);
    let id = vec3<f32>(0.3882, 0.4000, 0.9451);
    let tint = mix(mix(id, wn, sat(op * 1.5)), ok, sat((op - 0.5) * 2.0));

    let d1 = uv - vec2<f32>(-0.24, 0.30);
    let d2 = uv - vec2<f32>(0.26, 0.16);
    let d3 = uv - vec2<f32>(0.0, -0.34);
    var col = bg + tint * (0.19 * exp(-3.4 * dot(d1, d1)) + 0.14 * exp(-2.9 * dot(d2, d2)))
        + id * (0.11 * exp(-2.6 * dot(d3, d3)));

    let cp = uv - vec2<f32>(0.0, -0.02);
    let card = sd_box(cp, vec2<f32>(0.39, 0.54), 0.055);
    let card_m = 1.0 - smoothstep(-0.004, 0.004, card);
    let rim = exp(-abs(card) * 240.0) * (0.35 + 0.65 * sat(cp.y * 2.1 + 0.55));
    col = mix(col, col * 1.28 + vec3<f32>(0.03, 0.04, 0.06), card_m * 0.72);
    col += vec3<f32>(0.88, 0.94, 1.0) * rim * 0.34;

    let op0 = uv - vec2<f32>(0.0, 0.12);
    let rad = 0.145 + 0.022 * op + 0.006 * sat(abs(ov));
    let d_orb = length(op0) - rad;
    let orb_fill = 1.0 - smoothstep(-0.004, 0.004, d_orb);
    let orb_glow = exp(-max(d_orb, 0.0) * 14.0) * (0.35 + 0.65 * op);
    let orb_rim = exp(-abs(d_orb) * 180.0);

    let h_rad = rad + 0.035 + 0.11 * fract(hp * 1.35 + 0.12 * abs(hv));
    let halo = exp(-abs(length(op0) - h_rad) * 95.0) * (0.18 + 0.55 * hp);

    col += tint * (orb_glow * 0.65 + halo * 0.75);
    col = mix(col, mix(vec3<f32>(0.08, 0.11, 0.17), tint, 0.35 + 0.45 * op), orb_fill);
    col += mix(vec3<f32>(0.85, 0.92, 1.0), tint, 0.55) * orb_rim * 0.62;
    return vec4<f32>(col, 1.0);
}
