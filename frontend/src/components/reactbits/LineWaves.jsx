import { useEffect, useRef, useState } from "react";
import { Mesh, Program, Renderer, Triangle } from "ogl";

const VERTEX_SHADER = `
attribute vec2 uv;
attribute vec2 position;
varying vec2 vUv;
void main() {
  vUv = uv;
  gl_Position = vec4(position, 0.0, 1.0);
}
`;

const FRAGMENT_SHADER = `
precision highp float;
uniform float uTime;
uniform vec2 uResolution;
uniform vec3 uColorA;
uniform vec3 uColorB;
varying vec2 vUv;

void main() {
  vec2 uv = gl_FragCoord.xy / uResolution.xy;
  float wave1 = sin(uv.x * 6.0 + uTime * 0.6) * 0.08;
  float wave2 = cos(uv.x * 9.0 - uTime * 0.45) * 0.05;
  float line1 = smoothstep(0.014, 0.0, abs(uv.y - (0.35 + wave1)));
  float line2 = smoothstep(0.012, 0.0, abs(uv.y - (0.55 + wave2)));
  float line3 = smoothstep(0.010, 0.0, abs(uv.y - (0.72 - wave1 * 0.7)));

  vec3 col = uColorA * (line1 * 0.6 + line3 * 0.4) + uColorB * (line2 * 0.55);
  float alpha = clamp(line1 + line2 + line3, 0.0, 1.0) * 0.55;
  gl_FragColor = vec4(col, alpha);
}
`;

export default function LineWaves({ className = "" }) {
  const containerRef = useRef(null);
  const [fallback, setFallback] = useState(false);

  useEffect(() => {
    const prefersReduced = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
    if (prefersReduced) {
      setFallback(true);
      return;
    }

    const container = containerRef.current;
    if (!container) return;

    let renderer;
    let gl;
    let rafId = 0;

    try {
      renderer = new Renderer({ alpha: true, antialias: true });
      gl = renderer.gl;
      gl.clearColor(0, 0, 0, 0);
      container.appendChild(gl.canvas);
      gl.canvas.style.width = "100%";
      gl.canvas.style.height = "100%";
      gl.canvas.style.display = "block";
    } catch {
      setFallback(true);
      return;
    }

    const geometry = new Triangle(gl);
    const program = new Program(gl, {
      vertex: VERTEX_SHADER,
      fragment: FRAGMENT_SHADER,
      uniforms: {
        uTime: { value: 0 },
        uResolution: { value: [container.clientWidth || 800, container.clientHeight || 400] },
        uColorA: { value: [0.22, 0.74, 0.97] }, // sky-400
        uColorB: { value: [0.2, 0.83, 0.6] }, // emerald-400
      },
      transparent: true,
    });
    const mesh = new Mesh(gl, { geometry, program });

    function resize() {
      if (!container) return;
      const w = container.clientWidth || 1;
      const h = container.clientHeight || 1;
      renderer.setSize(w, h);
      program.uniforms.uResolution.value = [w, h];
    }
    resize();
    window.addEventListener("resize", resize);

    let last = performance.now();
    let elapsed = 0;

    function tick(now) {
      if (!document.hidden) {
        elapsed += (now - last) * 0.001;
        program.uniforms.uTime.value = elapsed;
        renderer.render({ scene: mesh });
      }
      last = now;
      rafId = requestAnimationFrame(tick);
    }
    rafId = requestAnimationFrame(tick);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener("resize", resize);
      if (gl.canvas && gl.canvas.parentNode === container) {
        container.removeChild(gl.canvas);
      }
    };
  }, []);

  return (
    <div
      ref={containerRef}
      aria-hidden="true"
      className={`pointer-events-none select-none overflow-hidden ${
        fallback
          ? "bg-gradient-to-br from-sky-950/30 via-slate-950/0 to-emerald-950/25"
          : ""
      } ${className}`}
    />
  );
}
