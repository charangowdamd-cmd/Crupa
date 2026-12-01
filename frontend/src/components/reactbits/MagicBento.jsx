import { useRef } from "react";
import gsap from "gsap";

export function BentoCard({ children, className = "" }) {
  const cardRef = useRef(null);
  const spotRef = useRef(null);

  function isReducedMotion() {
    return window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  }

  function handleMouseMove(e) {
    if (isReducedMotion() || !cardRef.current || !spotRef.current) return;
    const rect = cardRef.current.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const rx = ((y / rect.height) - 0.5) * -3;
    const ry = ((x / rect.width) - 0.5) * 3;

    gsap.to(cardRef.current, {
      rotateX: rx,
      rotateY: ry,
      transformPerspective: 900,
      duration: 0.25,
      ease: "power2.out",
    });
    spotRef.current.style.background = `radial-gradient(280px circle at ${x}px ${y}px, rgba(56, 189, 248, 0.12), transparent 70%)`;
  }

  function handleMouseLeave() {
    if (!cardRef.current || !spotRef.current) return;
    gsap.to(cardRef.current, {
      rotateX: 0,
      rotateY: 0,
      duration: 0.3,
      ease: "power2.out",
    });
    spotRef.current.style.background = "transparent";
  }

  return (
    <div
      ref={cardRef}
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      className={`relative overflow-hidden rounded-xl border border-slate-800 bg-slate-900/85 backdrop-blur-sm transition-colors hover:border-slate-700 ${className}`}
    >
      <div
        ref={spotRef}
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 transition-opacity duration-200"
      />
      <div className="relative z-10 h-full">{children}</div>
    </div>
  );
}

export default function MagicBento({ children, className = "" }) {
  return (
    <div className={`grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 ${className}`}>
      {children}
    </div>
  );
}
