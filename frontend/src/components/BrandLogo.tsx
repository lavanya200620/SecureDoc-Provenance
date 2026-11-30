interface Props {
  size?: number;
}

export function BrandLogo({ size = 44 }: Props) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="pgShieldGrad" x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1265D8" />
          <stop offset="55%" stopColor="#168BFA" />
          <stop offset="100%" stopColor="#21C8F2" />
        </linearGradient>
        <linearGradient id="pgCheckGrad" x1="25" y1="31" x2="41" y2="41" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1265D8" />
          <stop offset="100%" stopColor="#21C8F2" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="14" fill="#FFFFFF" />
      <path
        d="M32 6L11 14V30.5C11 43.8 19.9 55 32 59C44.1 55 53 43.8 53 30.5V14L32 6Z"
        fill="url(#pgShieldGrad)"
        stroke="#071B45"
        strokeWidth="2.4"
        strokeLinejoin="round"
      />
      <path
        d="M22.5 18H35.5L41.5 24V44C41.5 45.1 40.6 46 39.5 46H24.5C23.4 46 22.5 45.1 22.5 44V18Z"
        fill="#FFFFFF"
        stroke="#071B45"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path d="M35.5 18V24H41.5" stroke="#1265D8" strokeWidth="2" strokeLinejoin="round" />
      <path d="M26 27.5H33.5" stroke="#168BFA" strokeWidth="2" strokeLinecap="round" />
      <path
        d="M26.5 36L30.5 40L38.5 31.5"
        stroke="url(#pgCheckGrad)"
        strokeWidth="3.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
