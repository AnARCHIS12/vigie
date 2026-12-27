import type { SVGProps } from "react"
import { cn } from "@/lib/utils"

/** Lookout tower, the Vigie mark. Keep in sync with public/vigie.svg. */
export function VigieLogo({ className, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={cn("h-6 w-6", className)}
      {...props}
    >
      <path d="M8.5 22l1.6-11h3.8l1.6 11M6.5 22h11M9.3 16.5h5.4M9 11V7.5h6V11M8 11h8M8.5 7.5L12 4.5l3.5 3M2 7l3.5 1M22 7l-3.5 1M2.5 12.5l3-1M21.5 12.5l-3-1" />
    </svg>
  )
}
