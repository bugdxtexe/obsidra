"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

// Root path: client-side replace to the tasks home (FE-11). The static
// export / embedded builds have no server to issue a redirect, and a
// history-entry redirect (replace, not push) keeps Back from looping here.
export default function Home() {
  const router = useRouter();
  React.useEffect(() => {
    router.replace("/function/tasks");
  }, [router]);
  return null;
}
