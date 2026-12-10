import { useEffect, useState } from "react"
import { createClient } from "@/lib/supabase"
import type { User } from "@supabase/supabase-js"

export function useUser() {
  const [user, setUser] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const supabase = createClient()

  useEffect(() => {
    try {
      const rawUser = window.localStorage.getItem("user")
      const token = window.localStorage.getItem("access_token")
      if (rawUser && token) {
        const parsed = JSON.parse(rawUser)
        setUser({
          id: String(parsed.user_id ?? parsed.id ?? "local"),
          email: parsed.email,
          user_metadata: {
            role: parsed.role || "admin",
            name: parsed.user_name,
          },
        })
        setLoading(false)
        return
      }
    } catch {
      // ignore localStorage parse failures
    }

    supabase.auth.getSession().then(({ data: { session } }) => {
      setUser(session?.user ?? null)
      setLoading(false)
    })

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) => {
      setUser((prev: User | null) => session?.user ?? prev)
    })

    return () => {
      subscription.unsubscribe()
    }
  }, [supabase.auth])

  return { user, loading }
}
