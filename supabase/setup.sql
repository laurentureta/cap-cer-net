-- Cap-Cer Net : mise en place Supabase pour les notifications et l'anti-veille.
-- DÉJÀ APPLIQUÉ sur le projet actuel : il n'y a rien à relancer.
-- Ce fichier sert uniquement à refaire la même installation si le projet Supabase est recréé de zéro.
-- Prérequis : la table ccn_store et sa règle « ccn_team » existent (synchro de l'équipe).
-- Aucune clé secrète ici. La clé « publishable » (publique par conception) est à coller à la place de <CLE_PUBLIABLE>.

-- 1. Porte d'entrée : lisible uniquement avec le bon code équipe.
--    La règle d'accès est copiée depuis ccn_store, sans jamais afficher le code.
create table if not exists public.ccn_gate (id int primary key);
insert into public.ccn_gate (id) values (1) on conflict do nothing;
alter table public.ccn_gate enable row level security;
revoke insert, update, delete, truncate on public.ccn_gate from anon, authenticated;
do $$
declare e text;
begin
  select pg_get_expr(polqual, polrelid) into e from pg_policy
   where polname = 'ccn_team' and polrelid = 'public.ccn_store'::regclass;
  if e is null then raise exception 'politique ccn_team introuvable sur ccn_store'; end if;
  if exists (select 1 from pg_policy where polname = 'ccn_team' and polrelid = 'public.ccn_gate'::regclass) then
    execute 'drop policy ccn_team on public.ccn_gate';
  end if;
  execute format('create policy ccn_team on public.ccn_gate for select using (%s)', e);
end $$;

-- 2. Téléphones abonnés aux notifications (un par appareil). Fermée au public : seule la fonction « notify » y accède.
create table if not exists public.ccn_push (
  device     text primary key,
  staff      text not null,
  sub        jsonb not null,
  prefs      jsonb not null default '{}'::jsonb,
  ua         text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  fails      int not null default 0
);
create index if not exists ccn_push_staff_idx on public.ccn_push (staff);
alter table public.ccn_push enable row level security;
revoke all on public.ccn_push from anon, authenticated;

-- 3. Clés d'envoi (VAPID), créées par la fonction « notify » au premier appel. Fermée au public.
--    Supprimer la ligne régénère les clés : les téléphones se réabonnent seuls à l'ouverture de l'appli.
create table if not exists public.ccn_vapid (
  id         int primary key check (id = 1),
  pub        text not null,
  jwk        jsonb not null,
  created_at timestamptz not null default now()
);
alter table public.ccn_vapid enable row level security;
revoke all on public.ccn_vapid from anon, authenticated;

-- 4. Anti-veille : la base gratuite est mise en pause après environ une semaine sans activité.
--    Toutes les 6 heures, la base fait une vraie requête sur sa propre API (le même chemin que l'appli).
create extension if not exists pg_net with schema extensions;
create extension if not exists pg_cron with schema pg_catalog;
select cron.schedule(
  'ccn-keepalive',
  '17 */6 * * *',
  $$ select net.http_get(
       url := 'https://<ID_DU_PROJET>.supabase.co/rest/v1/ccn_gate?select=id',
       headers := jsonb_build_object('apikey', '<CLE_PUBLIABLE>'),
       timeout_milliseconds := 8000
     ) $$
);

-- 5. Fonction « notify » (dossier supabase/functions/notify) :
--      supabase functions deploy notify --no-verify-jwt
--    (l'accès est protégé par le code équipe, vérifié par la base via ccn_gate)
