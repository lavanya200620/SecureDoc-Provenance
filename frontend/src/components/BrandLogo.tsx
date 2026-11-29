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
      <path
        d="M32 4L10 12.5V30.5C10 44.2 19.4 55.9 32 60C44.6 55.9 54 44.2 54 30.5V12.5L32 4Z"
        fill="#EAF5FF"
        stroke="#164B7A"
        strokeWidth="3"
        strokeLinejoin="round"
      />
      <path
        d="M22 17H36L42 23V45C42 46.1 41.1 47 40 47H24C22.9 47 22 46.1 22 45V17Z"
        fill="#FFFFFF"
        stroke="#398BCB"
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      <path d="M36 17V23H42" stroke="#398BCB" strokeWidth="2.2" strokeLinejoin="round" />
      <circle cx="32" cy="27.5" r="2.2" stroke="#164B7A" strokeWidth="2" />
      <path d="M32 29.7V41" stroke="#164B7A" strokeWidth="2.2" strokeLinecap="round" />
      <path d="M28 33H36" stroke="#164B7A" strokeWidth="2.2" strokeLinecap="round" />
      <path
        d="M25.5 36.5C25.5 39.8 28.4 42 32 42C35.6 42 38.5 39.8 38.5 36.5"
        stroke="#164B7A"
        strokeWidth="2.2"
        strokeLinecap="round"
      />
    </svg>
  );
}
