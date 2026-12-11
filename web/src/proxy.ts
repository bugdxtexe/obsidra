// DEV-ONLY guard (FE-11): this Next proxy runs only under `next dev` /
// `next start`. The shipped builds (static export, Go-embedded webui) never
// execute it — there the only gate is the client-side check in
// app/(main)/layout.tsx. Treat this file as a convenience redirect for local
// development, NOT a security boundary: it checks cookie *presence* only,
// and the backend remains responsible for validating the token on every API
// call. Do not add authorization decisions here.
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

const AUTH_PAGES = ["/login", "/setup"];

export function proxy(request: NextRequest) {
  // Mock demo: no real login; let every page through (the client auth guard lets them through too).
  if (process.env.NEXT_PUBLIC_MOCK === "1") return NextResponse.next();

  const { pathname } = request.nextUrl;
  const token = request.cookies.get("obsidra_token")?.value;
  const isAuthPage = AUTH_PAGES.some((p) => pathname === p || pathname.startsWith(`${p}/`));

  // Not logged in -> redirect to the login page
  if (!token && !isAuthPage) {
    return NextResponse.redirect(new URL("/login", request.url));
  }

  // Logged in and visiting the login/setup page -> redirect to the main UI
  if (token && isAuthPage) {
    return NextResponse.redirect(new URL("/function/tasks", request.url));
  }

  return NextResponse.next();
}

export const config = {
  // Skip Next.js internal routes, API routes, favicon and static files under public/ (images, fonts, etc.)
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|api/|.*\\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf)$).*)",
  ],
};
