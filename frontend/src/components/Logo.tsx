export default function Logo({ size = 26, showText = true }: { size?: number; showText?: boolean }) {
  return (
    <div className="inline-flex items-center gap-2 select-none">
      <svg
        width={size}
        height={size}
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
      >
        <rect width="32" height="32" rx="7" fill="var(--accent)" />
        <path
          d="M16 5.5L7.5 9.2V15.6C7.5 20.8 11.1 25.3 16 26.8C20.9 25.3 24.5 20.8 24.5 15.6V9.2L16 5.5Z"
          stroke="#ffffff"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <path
          d="M12.5 19.5L16 11.5L19.5 19.5M13.8 17H18.2"
          stroke="#ffffff"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {showText && (
        <span className="font-semibold text-[15px] tracking-tight" style={{ color: "var(--text)" }}>
          AegisAuth
        </span>
      )}
    </div>
  );
}