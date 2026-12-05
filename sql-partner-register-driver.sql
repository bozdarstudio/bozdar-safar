-- =====================================================================
-- Boz Safar — PARTNER/AGENT SE NAYA DRIVER REGISTER (2026-12-05)
-- (partner_register_driver)
--
-- Boz ka hukm: Partner page (agent-panel) se Partner/Agent khud
-- naya driver register kar sake — wohi form jo Driver app ke
-- registration wizard mein hai (9 marhalay). App ka wizard driver
-- ke APNE phone/session se chalta hai; panel par doosra banda
-- (partner) bhar raha hai, is liye registration ka record banane
-- ka kaam is SECURITY DEFINER RPC ke zariye hota hai.
--
-- CALLER KI PEHCHAN (agent_set_photo / link_agent wala hi usool,
-- partner_set_driver_active ki tarz):
--   * Sirf AUTHENTICATED session.
--   * Caller ki agents row in do mein se ek saboot se milti hai:
--       (1) identity_links mein kind='agent' row
--           (auth_user_id = auth.uid(), subject_id = agents.id), YA
--       (2) JWT ki email == agents.email (verify-shuda email).
--   * Row ACTIVE ho aur archived NA ho. Partner ho ya Agent —
--     dono allowed hain (role ki koi pabandi nahi).
--   * agent_code hamesha CALLER ki apni row se ata hai — payload
--     se code kabhi nahi liya jata (koi apna code badal kar kisi
--     aur ke record mein driver nahi daal sakta).
--
-- DOHRAI KI ROK (app ke cnic_taken / plate_taken wale usool):
--   * CNIC: sirf digits mila kar — ye CNIC kisi driver par pehle
--     se ho to reject ("Ye CNIC pehle se darj hai").
--   * Mobile: aakhri 10 digits mila kar (03… / 92… dono shakal
--     ek hi mani jati hai) — duplicate mobile reject.
--   * Plate: app ka _normPlate (UPPERCASE + sirf A-Z/0-9) mila
--     kar — duplicate plate reject.
--
-- RECORD KI HAALAT:
--   * active = false, online = false, on_ride = false,
--     wallet_balance = 0 — bilkul Master ke createDriver jaisa.
--   * cnic_status / gaari_status / licence_status / selfie
--     status columns bilkul NAHI bheje jate — woh Master-owned
--     hain; backend ke apne defaults ('pending') hi rehte hain.
--     Isi liye record 'pending' haalat mein banta hai: driver
--     apni app mein login karke LIVE SELFIE (liveness) mukammal
--     karega, phir Master tasdeeq karke active karega.
--   * Driver ID app/Master wala hi format:
--     'drv-<epoch_ms>-<hex>'.
--   * terms_accepted_at = server ka now() — Sharait ki
--     qubooliyat payload ke terms_accepted=true par hi darj
--     hoti hai; baghair us ke registration ruk jati hai.
--
-- PAYLOAD (jsonb) — panel form ke fields:
--   name*, mobile*, email (driver ki apni Gmail — claim ke liye),
--   father_name, cnic_number*, dob (yyyy-MM-dd), zone*,
--   full_address, emergency_name, emergency_mobile,
--   licence_status ('has' | 'none'), licence_number,
--   licence_issue_date, licence_expiry_date,
--   vehicle* (Rickshaw|Bike|Car|Taxi|Van), vehicle_brand,
--   vehicle_model, vehicle_year, vehicle_color, plate*,
--   seating_capacity, vehicle_ownership (Self|Family|Rented|
--   Company), vehicle_owner_name, vehicle_features
--   ('AC,Luggage' wali shakl), imei,
--   cnic_front_path, cnic_back_path, licence_front_path,
--   licence_back_path, licence_selfie_path, reg_front_path,
--   reg_back_path, vehicle_photo_path, fitness_photo_path,
--   insurance_photo_path, character_photo_path,
--   profile_photo_path, terms_accepted* (true lazmi)
--   (* = lazmi)
--
-- WAPSI: nayi driver id (text). Ghalti par saaf Urdu paigham
-- ke saath exception — panel wohi paigham dikhati hai.
--
-- ADDITIVE ONLY: sirf naya function banta hai — koi table /
-- policy / data change NAHI hota. Idempotent (CREATE OR REPLACE).
--
-- Rollback: drop function public.partner_register_driver(jsonb);
-- =====================================================================

create or replace function public.partner_register_driver(
  p_payload jsonb
)
returns text
language plpgsql security definer set search_path = public as $$
declare
  v_uid   uuid := auth.uid();
  v_email text := lower(coalesce(auth.jwt() ->> 'email', ''));
  v_agent public.agents%rowtype;

  -- Bunyadi fields (saaf shakal mein)
  v_name    text := btrim(coalesce(p_payload ->> 'name', ''));
  v_mobile  text := regexp_replace(coalesce(p_payload ->> 'mobile', ''), '[^0-9]', '', 'g');
  v_cnic_d  text := regexp_replace(coalesce(p_payload ->> 'cnic_number', ''), '[^0-9]', '', 'g');
  v_cnic    text;
  v_zone    text := btrim(coalesce(p_payload ->> 'zone', ''));
  v_vehicle text := btrim(coalesce(p_payload ->> 'vehicle', ''));
  v_plate   text := btrim(coalesce(p_payload ->> 'plate', ''));
  v_demail  text := lower(btrim(coalesce(p_payload ->> 'email', '')));
  v_lic     text := lower(btrim(coalesce(p_payload ->> 'licence_status', '')));
  v_year    int;
  v_seats   int;
  v_id      text;
begin
  -- ---------- Caller ki pehchan ----------
  if auth.role() <> 'authenticated' or v_uid is null then
    raise exception 'Pehle login karein — session nahi mila.';
  end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'Form ki maloomat nahi mili — dobara koshish karein.';
  end if;

  select * into v_agent
    from public.agents a
   where a.active
     and not coalesce(a.archived, false)
     and (
       exists (
         select 1 from public.identity_links il
          where il.kind = 'agent'
            and il.auth_user_id = v_uid
            and il.subject_id = a.id
       )
       or (v_email <> '' and lower(coalesce(a.email, '')) = v_email)
     )
   limit 1;
  if not found then
    raise exception 'Aap ki Partner/Agent ID nahi mili ya band hai — Master se rabta karein.';
  end if;

  -- ---------- Mobile ki shakal (92… → 03…) ----------
  if v_mobile like '92%' and length(v_mobile) = 12 then
    v_mobile := '0' || substr(v_mobile, 3);
  end if;

  -- ---------- Lazmi jaanchein (wizard wale hi usool) ----------
  if length(v_name) < 3 then
    raise exception 'Driver ka poora naam likhein.';
  end if;
  if length(v_mobile) <> 11 or v_mobile not like '03%' then
    raise exception 'Driver ka sahi mobile number likhein (03xx xxxxxxx).';
  end if;
  if length(v_cnic_d) <> 13 then
    raise exception 'CNIC number 13 digits ka hona chahiye.';
  end if;
  if v_zone = '' then
    raise exception 'Driver ka sheher (zone) chunein.';
  end if;
  if v_vehicle not in ('Rickshaw', 'Bike', 'Car', 'Taxi', 'Van') then
    raise exception 'Gaari ki qisam chunein.';
  end if;
  if v_plate = '' then
    raise exception 'Gaari ka number plate likhein.';
  end if;
  if btrim(coalesce(p_payload ->> 'father_name', '')) <> ''
     and length(btrim(p_payload ->> 'father_name')) < 3 then
    raise exception 'Walid ka naam poora likhein.';
  end if;
  if v_demail <> '' and position('@' in v_demail) = 0 then
    raise exception 'Driver ka Gmail durust likhein.';
  end if;
  -- Sharait ki qubooliyat baghair registration NAHI (app wala
  -- usool: Sharait + Amanat dono ki tasdeeq lazmi hai — panel
  -- form dono checkbox mangti hai, yahan usi ka saboot ata hai).
  if coalesce((p_payload ->> 'terms_accepted')::boolean, false) is not true then
    raise exception 'Sharait ki qubooliyat lazmi hai — driver se sharait parh kar tasdeeq karwayein.';
  end if;
  -- Licence: 'has' ho to number lazmi (app wala usool).
  if v_lic = 'has'
     and btrim(coalesce(p_payload ->> 'licence_number', '')) = '' then
    raise exception 'Licence number likhein, ya "Licence nahi hai" chunein.';
  end if;
  -- Gaari ki malikiyat: apni na ho to maalik ka naam lazmi
  -- (wizard case 16 wala usool).
  if btrim(coalesce(p_payload ->> 'vehicle_ownership', '')) not in ('', 'Self')
     and length(btrim(coalesce(p_payload ->> 'vehicle_owner_name', ''))) < 3 then
    raise exception 'Gaari ke maalik ka naam likhein.';
  end if;

  -- ---------- Dohrai ki rok ----------
  -- CNIC — cnic_taken wala usool: sirf digits ka muqabla.
  if exists (
    select 1 from public.drivers d
     where regexp_replace(coalesce(d.cnic_number, ''), '[^0-9]', '', 'g') = v_cnic_d
  ) then
    raise exception 'Ye CNIC pehle se kisi driver ID par darj hai — doosri ID nahi ban sakti.';
  end if;
  -- Mobile — aakhri 10 digits ka muqabla (03…/92… ek hi hai).
  if exists (
    select 1 from public.drivers d
     where right(regexp_replace(coalesce(d.mobile, ''), '[^0-9]', '', 'g'), 10) = right(v_mobile, 10)
  ) then
    raise exception 'Ye mobile number pehle se kisi driver ID par darj hai.';
  end if;
  -- Plate — plate_taken wala usool: _normPlate (UPPERCASE,
  -- sirf A-Z/0-9) ka muqabla.
  if exists (
    select 1 from public.drivers d
     where upper(regexp_replace(coalesce(d.plate, ''), '[^A-Z0-9]', '', 'g'))
           = upper(regexp_replace(v_plate, '[^A-Z0-9]', '', 'g'))
  ) then
    raise exception 'Ye number plate pehle se kisi driver ID par darj hai.';
  end if;

  -- ---------- Values ki tayyari ----------
  -- CNIC app wali shakal mein: XXXXX-XXXXXXX-X
  v_cnic := substr(v_cnic_d, 1, 5) || '-' || substr(v_cnic_d, 6, 7)
            || '-' || substr(v_cnic_d, 13, 1);
  -- Saal / seating: sirf digits hon to number, warna NULL.
  v_year := case
    when btrim(coalesce(p_payload ->> 'vehicle_year', '')) ~ '^[0-9]{4}$'
    then (p_payload ->> 'vehicle_year')::int end;
  v_seats := case
    when btrim(coalesce(p_payload ->> 'seating_capacity', '')) ~ '^[0-9]+$'
    then (p_payload ->> 'seating_capacity')::int end;
  -- Driver ID — app/Master wala format: drv-<epoch_ms>-<hex>
  v_id := 'drv-'
          || (extract(epoch from clock_timestamp()) * 1000)::bigint::text
          || '-'
          || substr(md5(random()::text || clock_timestamp()::text
                        || v_uid::text), 1, 8);

  -- ---------- Record ----------
  -- Status columns (cnic_status / gaari_status / licence_status
  -- / selfie_doc_status waghera) jaan-boojh kar NAHI bheje —
  -- woh Master-owned hain, backend defaults ('pending') hi
  -- asal haalat hain. Licence ke number/tareekh/tasaveer
  -- registration DATA hai, woh jata hai.
  insert into public.drivers (
    id, name, mobile, email, vehicle, plate, zone,
    active, online, on_ride, wallet_balance,
    cnic_number, father_name, dob, full_address,
    emergency_name, emergency_mobile,
    licence_number, licence_issue_date, licence_expiry_date,
    vehicle_brand, vehicle_model, vehicle_year, vehicle_color,
    seating_capacity, vehicle_ownership, vehicle_owner_name,
    vehicle_features, imei,
    cnic_front_path, cnic_back_path,
    licence_photo_path, licence_front_path, licence_back_path,
    licence_selfie_path,
    reg_front_path, reg_back_path, vehicle_reg_path,
    vehicle_photo_path,
    fitness_photo_path, insurance_photo_path, character_photo_path,
    profile_photo_path,
    agent_code, radius_km, terms_accepted_at, updated_at
  ) values (
    v_id, v_name, v_mobile, nullif(v_demail, ''), v_vehicle,
    v_plate, v_zone,
    false, false, false, 0,
    v_cnic,
    nullif(btrim(coalesce(p_payload ->> 'father_name', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'dob', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'full_address', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'emergency_name', '')), ''),
    nullif(regexp_replace(coalesce(p_payload ->> 'emergency_mobile', ''), '[^0-9]', '', 'g'), ''),
    case when v_lic = 'has'
         then nullif(btrim(coalesce(p_payload ->> 'licence_number', '')), '') end,
    case when v_lic = 'has'
         then nullif(btrim(coalesce(p_payload ->> 'licence_issue_date', '')), '') end,
    case when v_lic = 'has'
         then nullif(btrim(coalesce(p_payload ->> 'licence_expiry_date', '')), '') end,
    nullif(btrim(coalesce(p_payload ->> 'vehicle_brand', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'vehicle_model', '')), ''),
    v_year,
    nullif(btrim(coalesce(p_payload ->> 'vehicle_color', '')), ''),
    v_seats,
    nullif(btrim(coalesce(p_payload ->> 'vehicle_ownership', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'vehicle_owner_name', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'vehicle_features', '')), ''),
    nullif(regexp_replace(coalesce(p_payload ->> 'imei', ''), '[^0-9]', '', 'g'), ''),
    nullif(btrim(coalesce(p_payload ->> 'cnic_front_path', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'cnic_back_path', '')), ''),
    case when v_lic = 'has'
         then coalesce(
           nullif(btrim(coalesce(p_payload ->> 'licence_photo_path', '')), ''),
           nullif(btrim(coalesce(p_payload ->> 'licence_front_path', '')), '')) end,
    case when v_lic = 'has'
         then nullif(btrim(coalesce(p_payload ->> 'licence_front_path', '')), '') end,
    case when v_lic = 'has'
         then nullif(btrim(coalesce(p_payload ->> 'licence_back_path', '')), '') end,
    case when v_lic = 'has'
         then nullif(btrim(coalesce(p_payload ->> 'licence_selfie_path', '')), '') end,
    nullif(btrim(coalesce(p_payload ->> 'reg_front_path', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'reg_back_path', '')), ''),
    -- App ka usool: vehicle_reg_path = registration book ki
    -- samne wali photo hi hai (reg_front se bharta hai).
    nullif(btrim(coalesce(p_payload ->> 'reg_front_path', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'vehicle_photo_path', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'fitness_photo_path', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'insurance_photo_path', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'character_photo_path', '')), ''),
    nullif(btrim(coalesce(p_payload ->> 'profile_photo_path', '')), ''),
    v_agent.code, 2, now(), now()
  );

  return v_id;
end $$;

revoke execute on function public.partner_register_driver(jsonb) from public;
grant execute on function public.partner_register_driver(jsonb) to authenticated;
