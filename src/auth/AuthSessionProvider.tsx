import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import config from "../resources/config/config";
import {
  type AuthSessionReason,
  type AuthSessionSnapshot,
  type AuthSessionStatus,
  type OAuthProvider,
  type OAuthStartResult,
  AUTH_EVENT_STORAGE_KEY,
  broadcastAuthEvent,
  clearLegacyAuthStorage,
  clearSupabaseSession,
  getLocalSession,
  parseAuthBroadcastEvent,
  startUnifiedOAuth,
  validateSessionCandidate,
} from "./session";

interface AuthSessionContextValue extends AuthSessionSnapshot {
  startOAuth: (provider: OAuthProvider) => Promise<OAuthStartResult>;
  signOut: () => Promise<void>;
  revalidateSession: () => Promise<AuthSessionSnapshot>;
  handleAccountDeleted: () => Promise<void>;
}

interface PendingSignedOutState {
  reason: AuthSessionReason;
  status: Extract<AuthSessionStatus, "anonymous" | "invalidated">;
}

const AuthSessionContext = createContext<AuthSessionContextValue | undefined>(
  undefined
);

const INITIAL_SNAPSHOT: AuthSessionSnapshot = {
  status: "booting",
  session: null,
  user: null,
};

export const AuthSessionProvider: React.FC<{
  children: React.ReactNode;
}> = ({ children }) => {
  const supabase = config.supabaseClient;
  const [snapshot, setSnapshot] =
    useState<AuthSessionSnapshot>(INITIAL_SNAPSHOT);
  const pendingSignedOutStateRef = useRef<PendingSignedOutState | null>(null);
  const sessionValidationRunRef = useRef(0);

  const cancelPendingSessionValidation = useCallback(() => {
    sessionValidationRunRef.current += 1;
  }, []);

  const applySnapshot = useCallback((nextSnapshot: AuthSessionSnapshot) => {
    setSnapshot((currentSnapshot) => {
      const currentUserId = currentSnapshot.user?.id ?? null;
      const nextUserId = nextSnapshot.user?.id ?? null;
      const currentAccessToken = currentSnapshot.session?.access_token ?? null;
      const nextAccessToken = nextSnapshot.session?.access_token ?? null;

      if (
        currentSnapshot.status === nextSnapshot.status &&
        currentSnapshot.reason === nextSnapshot.reason &&
        currentUserId === nextUserId &&
        currentAccessToken === nextAccessToken
      ) {
        return currentSnapshot;
      }

      return nextSnapshot;
    });
  }, []);

  const applyClearedState = useCallback(
    (
      status: Extract<AuthSessionStatus, "anonymous" | "invalidated">,
      reason: AuthSessionReason
    ) => {
      applySnapshot({
        status,
        session: null,
        user: null,
        reason,
      });
    },
    [applySnapshot]
  );

  const clearLocalSession = useCallback(
    async (
      status: Extract<AuthSessionStatus, "anonymous" | "invalidated">,
      reason: AuthSessionReason,
      broadcast = false
    ) => {
      cancelPendingSessionValidation();
      pendingSignedOutStateRef.current = { status, reason };
      clearLegacyAuthStorage();
      await clearSupabaseSession(supabase);
      applyClearedState(status, reason);
      if (broadcast) {
        broadcastAuthEvent(reason);
      }
      return {
        status,
        session: null,
        user: null,
        reason,
      } satisfies AuthSessionSnapshot;
    },
    [applyClearedState, cancelPendingSessionValidation, supabase]
  );

  const validateSessionAuthoritatively = useCallback(
    async (
      session: AuthSessionSnapshot["session"],
      mode: "foreground" | "background" = "foreground"
    ) => {
      if (!supabase || !session?.access_token || !session.user?.id) {
        if (mode === "background") {
          return null;
        }

        return clearLocalSession("anonymous", "signed_out");
      }

      const validationRun = sessionValidationRunRef.current + 1;
      sessionValidationRunRef.current = validationRun;

      const nextSnapshot = await validateSessionCandidate(supabase, session);
      if (sessionValidationRunRef.current !== validationRun) {
        return null;
      }

      if (nextSnapshot.status === "invalidated") {
        return clearLocalSession(
          "invalidated",
          nextSnapshot.reason || "invalid_session"
        );
      }

      applySnapshot(nextSnapshot);
      return nextSnapshot;
    },
    [applySnapshot, clearLocalSession, supabase]
  );

  const revalidateSession = useCallback(async () => {
    const localSnapshot = await getLocalSession(supabase);

    if (localSnapshot.status === "invalidated") {
      return clearLocalSession(
        "invalidated",
        localSnapshot.reason || "invalid_session"
      );
    }

    if (localSnapshot.status !== "authenticated" || !localSnapshot.session) {
      cancelPendingSessionValidation();
      applySnapshot(localSnapshot);
      return localSnapshot;
    }

    return (
      (await validateSessionAuthoritatively(localSnapshot.session)) ||
      localSnapshot
    );
  }, [
    applySnapshot,
    cancelPendingSessionValidation,
    clearLocalSession,
    supabase,
    validateSessionAuthoritatively,
  ]);

  // Boot: Instantly resolve from localStorage (no network call).
  // This eliminates the 'booting' state almost immediately.
  // onAuthStateChange below handles INITIAL_SESSION for the definitive state.
  useEffect(() => {
    const bootFromLocalStorage = async () => {
      const localSnapshot = await getLocalSession(supabase);
      applySnapshot(localSnapshot);

      if (localSnapshot.status === "authenticated" && localSnapshot.session) {
        void validateSessionAuthoritatively(
          localSnapshot.session,
          "background"
        );
      }
    };
    void bootFromLocalStorage();
  }, [applySnapshot, supabase, validateSessionAuthoritatively]);

  useEffect(() => {
    if (!supabase) {
      applySnapshot({
        status: "anonymous",
        session: null,
        user: null,
      });
      return;
    }

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange(async (event, nextSession) => {
      if (event === "SIGNED_OUT" || !nextSession) {
        cancelPendingSessionValidation();
        const pendingState = pendingSignedOutStateRef.current;
        pendingSignedOutStateRef.current = null;

        applySnapshot({
          status: pendingState?.status || "anonymous",
          session: null,
          user: null,
          reason: pendingState?.reason,
        });
        return;
      }

      // Trust the session provided by Supabase events directly.
      // Supabase has already validated the token before firing the event.
      // This eliminates redundant getUser() network calls on every
      // INITIAL_SESSION, SIGNED_IN, and TOKEN_REFRESHED event.
      if (nextSession.user?.id && nextSession.access_token) {
        applySnapshot({
          status: "authenticated",
          session: nextSession,
          user: nextSession.user,
        });

        void validateSessionAuthoritatively(nextSession, "background");
      } else {
        cancelPendingSessionValidation();
        applySnapshot({
          status: "anonymous",
          session: null,
          user: null,
        });
      }
    });

    // Soft revalidation for focus/visibility — only reads localStorage,
    // no server-side getUser() call. This prevents session drops when
    // switching tabs. Supabase's autoRefreshToken handles token renewal.
    const handleSoftRevalidation = async () => {
      const localSnapshot = await getLocalSession(supabase);

      if (localSnapshot.status === "invalidated") {
        await clearLocalSession(
          "invalidated",
          localSnapshot.reason || "invalid_session"
        );
        return;
      }

      // Only update if local session still exists (no-op if anonymous)
      if (localSnapshot.status === "authenticated") {
        applySnapshot(localSnapshot);
      }
    };

    const handleWindowFocus = () => {
      void handleSoftRevalidation();
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void handleSoftRevalidation();
      }
    };

    const handleStorage = (storageEvent: StorageEvent) => {
      if (
        storageEvent.key !== AUTH_EVENT_STORAGE_KEY ||
        !storageEvent.newValue
      ) {
        return;
      }

      const payload = parseAuthBroadcastEvent(storageEvent.newValue);
      if (!payload) {
        return;
      }

      const nextStatus =
        payload.reason === "signed_out" ? "anonymous" : "invalidated";
      void clearLocalSession(nextStatus, payload.reason, false);
    };

    window.addEventListener("focus", handleWindowFocus);
    window.addEventListener("storage", handleStorage);
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      cancelPendingSessionValidation();
      subscription.unsubscribe();
      window.removeEventListener("focus", handleWindowFocus);
      window.removeEventListener("storage", handleStorage);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [
    applySnapshot,
    cancelPendingSessionValidation,
    clearLocalSession,
    supabase,
    validateSessionAuthoritatively,
  ]);

  const startOAuth = useCallback(
    async (provider: OAuthProvider) => startUnifiedOAuth(provider, supabase),
    [supabase]
  );

  const signOut = useCallback(async () => {
    clearLegacyAuthStorage();

    if (!supabase) {
      applyClearedState("anonymous", "signed_out");
      return;
    }

    pendingSignedOutStateRef.current = {
      status: "anonymous",
      reason: "signed_out",
    };

    try {
      await supabase.auth.signOut();
    } catch (error) {
      console.error("[AuthSession] Sign-out failed, clearing locally:", error);
      await clearSupabaseSession(supabase);
    }

    applyClearedState("anonymous", "signed_out");
    broadcastAuthEvent("signed_out");
  }, [applyClearedState, supabase]);

  const handleAccountDeleted = useCallback(async () => {
    await clearLocalSession("invalidated", "deleted", true);
  }, [clearLocalSession]);

  const value = useMemo<AuthSessionContextValue>(
    () => ({
      ...snapshot,
      startOAuth,
      signOut,
      revalidateSession,
      handleAccountDeleted,
    }),
    [handleAccountDeleted, revalidateSession, signOut, snapshot, startOAuth]
  );

  return (
    <AuthSessionContext.Provider value={value}>
      {children}
    </AuthSessionContext.Provider>
  );
};

export function useAuthSession() {
  const context = useContext(AuthSessionContext);

  if (!context) {
    throw new Error(
      "useAuthSession must be used within an AuthSessionProvider"
    );
  }

  return context;
}
