-- OptiCom : base de données et règles d'accès
-- À coller une seule fois dans Supabase > SQL Editor > New query, puis "Run".
-- Remplacez l'adresse e-mail de l'administrateur à la dernière ligne avant d'exécuter.

create extension if not exists pgcrypto with schema extensions;

-- Administrateurs (par adresse e-mail)
create table if not exists public.admins (
  email text primary key
);

-- Commerciaux : un compte de connexion = un espace personnel
create table if not exists public.commerciaux (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text unique not null,
  prenom text not null,
  nom text,
  pseudo text,
  telephone text,
  actif boolean not null default true,
  created_at timestamptz not null default now()
);

-- Prospects et clients (un client = un prospect au statut "Client")
create table if not exists public.prospects (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references public.commerciaux(user_id) on delete cascade,
  entreprise text not null,
  interlocuteur text,
  fonction text,
  telephone text,
  canal text,
  statut text not null default 'Prospecté',
  note text,
  date date not null default current_date,
  offre text,
  montant numeric,
  duree integer,
  date_souscription date,
  hist_renouv jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists prospects_owner_idx on public.prospects(owner);

-- Fonctions de contrôle
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admins where lower(email) = lower(auth.jwt() ->> 'email'));
$$;

create or replace function public.is_active_commercial() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.commerciaux where user_id = auth.uid() and actif);
$$;

-- L'administrateur peut définir un nouveau mot de passe pour un commercial
create or replace function public.admin_set_password(target uuid, new_password text) returns void
language plpgsql security definer set search_path = public, extensions, auth as $$
begin
  if not public.is_admin() then raise exception 'Accès refusé'; end if;
  if length(new_password) < 8 then raise exception 'Mot de passe trop court (8 caractères minimum)'; end if;
  if not exists (select 1 from public.commerciaux where user_id = target) then raise exception 'Commercial inconnu'; end if;
  update auth.users set encrypted_password = extensions.crypt(new_password, extensions.gen_salt('bf')), updated_at = now() where id = target;
end $$;
revoke all on function public.admin_set_password(uuid, text) from public, anon;
grant execute on function public.admin_set_password(uuid, text) to authenticated;

-- Date de mise à jour automatique
create or replace function public.touch_updated_at() returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end $$;
drop trigger if exists prospects_touch on public.prospects;
create trigger prospects_touch before update on public.prospects for each row execute function public.touch_updated_at();

-- Règles d'accès (Row Level Security)
alter table public.admins enable row level security;
alter table public.commerciaux enable row level security;
alter table public.prospects enable row level security;

drop policy if exists admins_read on public.admins;
create policy admins_read on public.admins for select to authenticated using (public.is_admin());

drop policy if exists com_read on public.commerciaux;
create policy com_read on public.commerciaux for select to authenticated using (user_id = auth.uid() or public.is_admin());
drop policy if exists com_admin_insert on public.commerciaux;
create policy com_admin_insert on public.commerciaux for insert to authenticated with check (public.is_admin());
drop policy if exists com_admin_update on public.commerciaux;
create policy com_admin_update on public.commerciaux for update to authenticated using (public.is_admin()) with check (public.is_admin());
drop policy if exists com_admin_delete on public.commerciaux;
create policy com_admin_delete on public.commerciaux for delete to authenticated using (public.is_admin());

-- Chaque commercial actif ne voit et ne modifie que ses propres lignes ; l'administrateur voit et modifie tout.
drop policy if exists pro_read on public.prospects;
create policy pro_read on public.prospects for select to authenticated using ((owner = auth.uid() and public.is_active_commercial()) or public.is_admin());
drop policy if exists pro_insert on public.prospects;
create policy pro_insert on public.prospects for insert to authenticated with check ((owner = auth.uid() and public.is_active_commercial()) or public.is_admin());
drop policy if exists pro_update on public.prospects;
create policy pro_update on public.prospects for update to authenticated using ((owner = auth.uid() and public.is_active_commercial()) or public.is_admin()) with check ((owner = auth.uid() and public.is_active_commercial()) or public.is_admin());
drop policy if exists pro_delete on public.prospects;
create policy pro_delete on public.prospects for delete to authenticated using ((owner = auth.uid() and public.is_active_commercial()) or public.is_admin());

-- >>> Mettez ici l'adresse e-mail de l'administrateur (celle du compte créé dans Authentication > Users)
insert into public.admins(email) values ('ADRESSE-EMAIL-DE-L-ADMIN@exemple.com') on conflict do nothing;
