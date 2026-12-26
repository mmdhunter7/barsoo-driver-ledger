REVOKE UPDATE ON public.profiles FROM anon, authenticated;
GRANT UPDATE (phone, avatar_url) ON public.profiles TO authenticated;

CREATE OR REPLACE FUNCTION public.guard_own_avatar_path()
RETURNS trigger LANGUAGE plpgsql SET search_path TO 'public' AS $$
BEGIN
  IF auth.uid() = NEW.id AND NEW.avatar_url IS DISTINCT FROM OLD.avatar_url AND NEW.avatar_url IS NOT NULL
     AND NOT starts_with(NEW.avatar_url, auth.uid()::text || '/') THEN
    RAISE EXCEPTION 'invalid avatar path' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS guard_own_avatar_path ON public.profiles;
CREATE TRIGGER guard_own_avatar_path BEFORE UPDATE ON public.profiles FOR EACH ROW EXECUTE FUNCTION public.guard_own_avatar_path();

DROP POLICY "Everyone reads rewards, only the person reads their penalties" ON public.rewards_penalties;
CREATE POLICY "Everyone reads rewards, only the person reads their penalties" ON public.rewards_penalties FOR SELECT TO authenticated
USING (has_role(auth.uid(), 'admin'::app_role) OR ((has_role(auth.uid(), 'driver'::app_role) OR has_role(auth.uid(), 'employee'::app_role)) AND (kind = 'reward' OR person_id = auth.uid())));

REVOKE ALL ON public.driver_document_alerts, public.mission_driver_folders, public.standby_driver_folders FROM anon;
REVOKE TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.is_mission_driver(uuid, uuid), public.is_mission_passenger(uuid, uuid) FROM PUBLIC, anon;