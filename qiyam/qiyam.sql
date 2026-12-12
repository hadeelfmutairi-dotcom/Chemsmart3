-- رحلة القيم | قيمي تصنع أثري — إعداد قاعدة البيانات (Supabase)
-- شغّلي هذا الملف مرة واحدة في SQL Editor. لا يمس جداول منصة الكيمياء.
create extension if not exists pgcrypto with schema extensions;
create temp table if not exists _qcfg as select 'CHANGE-ME-QV'::text as admin_pw;

create table if not exists qv_staff(id uuid primary key default gen_random_uuid(),username text unique not null,name text not null,role text not null check(role in('principal','coordinator','teacher')),pw_hash text not null,token text unique,active boolean not null default true,fails int not null default 0,locked_until timestamptz,created_at timestamptz default now());
create table if not exists qv_classes(id uuid primary key default gen_random_uuid(),name text not null,code text unique not null,target int not null default 30,teacher_id uuid references qv_staff(id) on delete set null,created_at timestamptz default now());
create table if not exists qv_students(id uuid primary key default gen_random_uuid(),class_id uuid not null references qv_classes(id) on delete cascade,name text not null,pin_hash text,token text unique,family text unique not null,ppin_hash text,ptoken text unique,fails int not null default 0,pfails int not null default 0,locked_until timestamptz,plocked_until timestamptz,created timestamptz default now(),unique(class_id,name));
create table if not exists qv_events(id uuid primary key default gen_random_uuid(),sid uuid not null references qv_students(id) on delete cascade,actor text not null,kind text not null,value text,data jsonb not null default '{}',status text,feedback text,at timestamptz not null default now());
create index if not exists qv_events_sid on qv_events(sid);
create table if not exists qv_wall(id uuid primary key default gen_random_uuid(),role text not null,text text not null,status text not null default 'pending',at timestamptz default now());
create table if not exists qv_content(id int primary key default 1 check(id=1),data jsonb,updated_at timestamptz default now());
alter table qv_staff enable row level security;alter table qv_classes enable row level security;alter table qv_students enable row level security;alter table qv_events enable row level security;alter table qv_wall enable row level security;alter table qv_content enable row level security;
revoke all on qv_staff,qv_classes,qv_students,qv_events,qv_wall,qv_content from anon,authenticated;

create or replace function qv_rand(n int) returns text language sql volatile as $$
 select string_agg(substr('ABCDEFGHJKLMNPQRSTUVWXYZ23456789',1+floor(random()*32)::int,1),'') from generate_series(1,n) $$;
create or replace function qv_tok() returns text language sql volatile set search_path=public,extensions as $$ select encode(extensions.gen_random_bytes(24),'hex') $$;
create or replace function qv_ev(e qv_events,strip boolean default false) returns jsonb language sql stable as $$
 select jsonb_build_object('id',e.id,'sid',e.sid,'actor',e.actor,'kind',e.kind,'value',e.value,'data',case when strip then e.data-'evidence' else e.data end,'status',e.status,'feedback',e.feedback,'at',e.at,'has_ev',e.data ? 'evidence') $$;
create or replace function qv_staff_by(p_tok text) returns qv_staff language plpgsql stable security definer set search_path=public as $$
declare u qv_staff; begin select * into u from qv_staff where token=p_tok and p_tok is not null and active; if u.id is null then raise exception 'انتهت جلسة الموظفة، سجّلي الدخول من جديد'; end if; return u; end $$;
create or replace function qv_is_adm(u qv_staff) returns boolean language sql immutable as $$ select u.role in('principal','coordinator') $$;
create or replace function qv_in_scope(u qv_staff,p_class uuid) returns boolean language sql stable security definer set search_path=public as $$
 select qv_is_adm(u) or exists(select 1 from qv_classes c where c.id=p_class and c.teacher_id=u.id) $$;

create or replace function qv_public_stats() returns jsonb language sql stable security definer set search_path=public as $$
 select jsonb_build_object('students',(select count(*) from qv_students),'parents',(select count(*) from qv_students where ppin_hash is not null),
 'stations',(select count(distinct (sid,value)) from qv_events where kind='reflect'),
 'stamps',(select count(*) from qv_events where kind='ch_submit' and status='approved' and data->>'type'='school'),
 'families',(select count(*) from qv_events where kind='p_stamp'),
 'wall',coalesce((select jsonb_agg(jsonb_build_object('text',text,'role',role,'at',at) order by at desc) from (select * from qv_wall where status='approved' order by at desc limit 12) w),'[]'::jsonb)) $$;
create or replace function qv_content_get() returns jsonb language sql stable security definer set search_path=public as $$ select data from qv_content where id=1 $$;

create or replace function qv_s_join(p_code text,p_name text,p_pin text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare c qv_classes; s qv_students; nm text:=regexp_replace(btrim(coalesce(p_name,'')),'\s+',' ','g'); t text:=qv_tok(); begin
 select * into c from qv_classes where code=upper(btrim(coalesce(p_code,''))); if c.id is null then raise exception 'رمز الفصل غير صحيح، تأكدي منه مع معلمتك'; end if;
 if length(nm)<2 or length(nm)>60 then raise exception 'اكتبي اسمك'; end if; if coalesce(p_pin,'') !~ '^\d{4}$' then raise exception 'الرمز السري 4 أرقام'; end if;
 select * into s from qv_students where class_id=c.id and name=nm;
 if s.id is null then insert into qv_students(class_id,name,pin_hash,token,family) values(c.id,nm,crypt(p_pin,gen_salt('bf')),t,qv_rand(6)) returning * into s;
 else
  if s.locked_until>now() then raise exception 'محاولات كثيرة خاطئة، حاولي بعد 10 دقائق'; end if;
  if s.pin_hash is null then update qv_students set pin_hash=crypt(p_pin,gen_salt('bf')) where id=s.id;
  elsif s.pin_hash<>crypt(p_pin,s.pin_hash) then
   update qv_students set fails=fails+1,locked_until=case when fails+1>=5 then now()+interval '10 minutes' end where id=s.id;
   return jsonb_build_object('error','الرمز السري غير صحيح. إن نسيتِه اطلبي من معلمتك إعادة تعيينه'); end if;
  update qv_students set token=t,fails=0,locked_until=null where id=s.id; end if;
 return jsonb_build_object('token',t,'name',nm,'cls',c.name); end $$;
create or replace function qv_s(p_tok text) returns qv_students language plpgsql stable security definer set search_path=public as $$
declare s qv_students; begin select * into s from qv_students where token=p_tok and p_tok is not null; if s.id is null then raise exception 'انتهت الجلسة، سجّلي الدخول من جديد'; end if; return s; end $$;
create or replace function qv_s_state(p_tok text) returns jsonb language plpgsql stable security definer set search_path=public as $$
declare s qv_students:=qv_s(p_tok); begin
 return jsonb_build_object('me',jsonb_build_object('name',s.name,'cls',(select name from qv_classes where id=s.class_id),'family',s.family,'parent_linked',s.ppin_hash is not null),
  'events',coalesce((select jsonb_agg(qv_ev(e) order by e.at) from qv_events e where e.sid=s.id),'[]'::jsonb)); end $$;
create or replace function qv_s_log(p_tok text,p_kind text,p_value text default null,p_data jsonb default '{}') returns jsonb language plpgsql security definer set search_path=public as $$
declare s qv_students:=qv_s(p_tok); e qv_events; st text; d jsonb:=coalesce(p_data,'{}'); begin
 if p_kind not in('pre','post','follow','story','reflect','ch_start','ch_step','ch_submit') then raise exception 'نوع غير مسموح'; end if;
 if length(d::text)>400000 then raise exception 'الصورة كبيرة جدًا'; end if;
 if p_kind in('pre','post','follow') and exists(select 1 from qv_events where sid=s.id and kind=p_kind) then raise exception 'سبق تسجيل هذا المقياس'; end if;
 if (select count(*) from qv_events where sid=s.id and at>now()-interval '1 hour')>200 then raise exception 'نشاط كثيف، حاولي لاحقًا'; end if;
 if p_kind='ch_submit' then st:=case when d->>'type'='home' then (case when exists(select 1 from qv_events where sid=s.id and kind='p_stamp' and value=p_value) then 'approved' else 'family' end) else 'pending' end; end if;
 insert into qv_events(sid,actor,kind,value,data,status) values(s.id,'s',p_kind,p_value,d,st) returning * into e; return qv_ev(e); end $$;
create or replace function qv_s_family_new(p_tok text) returns jsonb language plpgsql security definer set search_path=public as $$
declare s qv_students:=qv_s(p_tok); f text:=qv_rand(6); begin update qv_students set family=f,ppin_hash=null,ptoken=null,pfails=0 where id=s.id; return jsonb_build_object('family',f); end $$;

create or replace function qv_p_link(p_family text,p_pin text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare s qv_students; t text:=qv_tok(); begin
 select * into s from qv_students where family=upper(btrim(coalesce(p_family,''))); if s.id is null then raise exception 'رمز الأسرة غير صحيح'; end if;
 if coalesce(p_pin,'') !~ '^\d{4,6}$' then raise exception 'الرمز السري من 4 إلى 6 أرقام'; end if;
 if s.plocked_until>now() then raise exception 'محاولات كثيرة خاطئة، حاولي بعد 10 دقائق'; end if;
 if s.ppin_hash is null then update qv_students set ppin_hash=crypt(p_pin,gen_salt('bf')) where id=s.id;
 elsif s.ppin_hash<>crypt(p_pin,s.ppin_hash) then update qv_students set pfails=pfails+1,plocked_until=case when pfails+1>=5 then now()+interval '10 minutes' end where id=s.id;
  return jsonb_build_object('error','الرمز السري لولي الأمر غير صحيح. يمكن لابنتك إنشاء رمز أسرة جديد'); end if;
 update qv_students set ptoken=t,pfails=0,plocked_until=null where id=s.id; return jsonb_build_object('token',t,'child',s.name); end $$;
create or replace function qv_p(p_tok text) returns qv_students language plpgsql stable security definer set search_path=public as $$
declare s qv_students; begin select * into s from qv_students where ptoken=p_tok and p_tok is not null; if s.id is null then raise exception 'انتهت جلسة ولي الأمر، سجّلي الدخول من جديد'; end if; return s; end $$;
create or replace function qv_p_state(p_tok text) returns jsonb language plpgsql stable security definer set search_path=public as $$
declare s qv_students:=qv_p(p_tok); begin return jsonb_build_object('child',jsonb_build_object('name',s.name,'cls',(select name from qv_classes where id=s.class_id)),
 'events',coalesce((select jsonb_agg(qv_ev(e,true) order by e.at) from qv_events e where e.sid=s.id),'[]'::jsonb)); end $$;
create or replace function qv_p_log(p_tok text,p_kind text,p_value text default null,p_data jsonb default '{}') returns jsonb language plpgsql security definer set search_path=public as $$
declare s qv_students:=qv_p(p_tok); e qv_events; begin
 if p_kind not in('p_stamp','p_dialogue','p_pre','p_post','p_suggest') then raise exception 'نوع غير مسموح'; end if;
 if length(coalesce(p_data,'{}')::text)>5000 then raise exception 'النص طويل'; end if;
 if p_kind in('p_pre','p_post') and exists(select 1 from qv_events where sid=s.id and kind=p_kind) then raise exception 'سبق تسجيل هذا المقياس'; end if;
 insert into qv_events(sid,actor,kind,value,data) values(s.id,'p',p_kind,p_value,coalesce(p_data,'{}')) returning * into e;
 if p_kind='p_stamp' then update qv_events set status='approved' where sid=s.id and kind='ch_submit' and value=p_value and data->>'type'='home'; end if;
 return qv_ev(e); end $$;
create or replace function qv_wall_post(p_tok text,p_text text) returns jsonb language plpgsql security definer set search_path=public as $$
declare r text; t text:=btrim(coalesce(p_text,'')); begin
 if exists(select 1 from qv_students where token=p_tok and p_tok is not null) then r:='student'; elsif exists(select 1 from qv_students where ptoken=p_tok and p_tok is not null) then r:='parent'; else raise exception 'انتهت الجلسة، سجّلي الدخول من جديد'; end if;
 if length(t)<5 or length(t)>280 then raise exception 'اكتبي من 5 إلى 280 حرفًا'; end if;
 if (select count(*) from qv_wall where status='pending')>500 then raise exception 'الجدار ممتلئ بانتظار المراجعة'; end if;
 insert into qv_wall(role,text) values(r,t); return '{"ok":true}'; end $$;

create or replace function qv_staff_login(p_user text,p_pw text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u qv_staff; t text:=qv_tok(); begin select * into u from qv_staff where username=lower(btrim(coalesce(p_user,''))) and active;
 if u.id is null then raise exception 'اسم المستخدم أو كلمة المرور غير صحيحة'; end if;
 if u.locked_until>now() then raise exception 'محاولات كثيرة خاطئة، حاولي بعد 10 دقائق'; end if;
 if u.pw_hash<>crypt(coalesce(p_pw,''),u.pw_hash) then update qv_staff set fails=fails+1,locked_until=case when fails+1>=5 then now()+interval '10 minutes' end where id=u.id; return jsonb_build_object('error','اسم المستخدم أو كلمة المرور غير صحيحة'); end if;
 update qv_staff set token=t,fails=0,locked_until=null where id=u.id; return jsonb_build_object('token',t,'name',u.name,'role',u.role,'user',u.username); end $$;
create or replace function qv_staff_dash(p_tok text) returns jsonb language plpgsql stable security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); a boolean:=qv_is_adm(u); begin
 return jsonb_build_object('me',jsonb_build_object('name',u.name,'role',u.role,'user',u.username),
 'classes',coalesce((select jsonb_agg(jsonb_build_object('id',c.id,'name',c.name,'code',c.code,'target',c.target,'teacher_id',c.teacher_id,'teacher',(select name from qv_staff where id=c.teacher_id)) order by c.created_at) from qv_classes c where a or c.teacher_id=u.id),'[]'::jsonb),
 'students',coalesce((select jsonb_agg(jsonb_build_object('id',s.id,'class_id',s.class_id,'name',s.name,'created',s.created,'parent_linked',s.ppin_hash is not null) order by s.name) from qv_students s join qv_classes c on c.id=s.class_id where a or c.teacher_id=u.id),'[]'::jsonb),
 'events',coalesce((select jsonb_agg(qv_ev(e,true) order by e.at) from qv_events e join qv_students s on s.id=e.sid join qv_classes c on c.id=s.class_id where a or c.teacher_id=u.id),'[]'::jsonb),
 'wall',case when a then coalesce((select jsonb_agg(jsonb_build_object('id',id,'role',role,'text',text,'status',status,'at',at) order by at desc) from qv_wall),'[]'::jsonb) else '[]'::jsonb end,
 'staff',case when a then coalesce((select jsonb_agg(jsonb_build_object('id',id,'user',username,'name',name,'role',role,'active',active) order by created_at) from qv_staff),'[]'::jsonb) else '[]'::jsonb end); end $$;
create or replace function qv_staff_event(p_tok text,p_id uuid) returns jsonb language plpgsql stable security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); e qv_events; cid uuid; begin select * into e from qv_events where id=p_id; if e.id is null then raise exception 'غير موجود'; end if;
 select class_id into cid from qv_students where id=e.sid; if not qv_in_scope(u,cid) then raise exception 'لا صلاحية'; end if; return qv_ev(e); end $$;
create or replace function qv_staff_review(p_tok text,p_id uuid,p_status text,p_feedback text default '') returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); e qv_events; cid uuid; begin select * into e from qv_events where id=p_id and kind='ch_submit'; if e.id is null then raise exception 'غير موجود'; end if;
 select class_id into cid from qv_students where id=e.sid; if not qv_in_scope(u,cid) then raise exception 'لا صلاحية'; end if;
 if p_status not in('approved','returned') then raise exception 'حالة غير صحيحة'; end if;
 update qv_events set status=p_status,feedback=left(coalesce(p_feedback,''),500) where id=p_id; return '{"ok":true}'; end $$;
create or replace function qv_class_save(p_tok text,p_name text,p_target int default 30) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); c qv_classes; begin if length(btrim(coalesce(p_name,'')))<2 then raise exception 'اكتبي اسم الفصل'; end if;
 if (select count(*) from qv_classes where teacher_id=u.id)>=40 then raise exception 'الحد الأقصى 40 فصلًا'; end if;
 insert into qv_classes(name,code,target,teacher_id) values(btrim(p_name),'QV'||qv_rand(4),greatest(1,coalesce(p_target,30)),u.id) returning * into c;
 return jsonb_build_object('id',c.id,'name',c.name,'code',c.code,'target',c.target); end $$;
create or replace function qv_class_delete(p_tok text,p_id uuid) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); begin if not qv_in_scope(u,p_id) then raise exception 'لا صلاحية'; end if; delete from qv_classes where id=p_id; return '{"ok":true}'; end $$;
create or replace function qv_student_reset(p_tok text,p_sid uuid) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); cid uuid; begin select class_id into cid from qv_students where id=p_sid; if cid is null then raise exception 'غير موجودة'; end if; if not qv_in_scope(u,cid) then raise exception 'لا صلاحية'; end if;
 update qv_students set pin_hash=null,token=null,fails=0,locked_until=null where id=p_sid; return '{"ok":true}'; end $$;
create or replace function qv_student_delete(p_tok text,p_sid uuid) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); cid uuid; begin select class_id into cid from qv_students where id=p_sid; if cid is null then raise exception 'غير موجودة'; end if; if not qv_in_scope(u,cid) then raise exception 'لا صلاحية'; end if;
 delete from qv_students where id=p_sid; return '{"ok":true}'; end $$;
create or replace function qv_content_set(p_tok text,p_content jsonb) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); begin if not qv_is_adm(u) then raise exception 'تعديل المحتوى للمنسقة والمديرة فقط'; end if;
 if length(coalesce(p_content,'null')::text)>300000 then raise exception 'المحتوى كبير جدًا'; end if;
 insert into qv_content(id,data,updated_at) values(1,p_content,now()) on conflict(id) do update set data=excluded.data,updated_at=now(); return '{"ok":true}'; end $$;
create or replace function qv_wall_moderate(p_tok text,p_id uuid,p_status text) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); begin if not qv_is_adm(u) then raise exception 'لا صلاحية'; end if;
 if p_status='deleted' then delete from qv_wall where id=p_id; elsif p_status in('approved','rejected') then update qv_wall set status=p_status where id=p_id; else raise exception 'حالة غير صحيحة'; end if; return '{"ok":true}'; end $$;
create or replace function qv_staff_save(p_tok text,p_user text,p_role text,p_name text default null,p_pw text default null,p_active boolean default null) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u qv_staff:=qv_staff_by(p_tok); s qv_staff; usr text:=lower(btrim(coalesce(p_user,''))); begin
 if not qv_is_adm(u) then raise exception 'لا صلاحية'; end if; if p_role not in('principal','coordinator','teacher') then raise exception 'دور غير صحيح'; end if;
 if usr !~ '^[a-z0-9._-]{3,30}$' then raise exception 'اسم المستخدم: أحرف إنجليزية وأرقام (3 أحرف فأكثر)'; end if;
 select * into s from qv_staff where username=usr;
 if s.id is null then if coalesce(length(p_pw),0)<6 then raise exception 'كلمة المرور 6 أحرف فأكثر'; end if;
  insert into qv_staff(username,name,role,pw_hash) values(usr,coalesce(nullif(btrim(p_name),''),usr),p_role,crypt(p_pw,gen_salt('bf')));
 else if s.id=u.id and p_active=false then raise exception 'لا يمكنك تعطيل حسابك'; end if;
  if p_pw is not null and length(p_pw)<6 then raise exception 'كلمة المرور 6 أحرف فأكثر'; end if;
  update qv_staff set name=coalesce(nullif(btrim(p_name),''),name),role=p_role,pw_hash=case when p_pw is not null then crypt(p_pw,gen_salt('bf')) else pw_hash end,
   token=case when p_pw is not null or p_active=false then null else token end,active=coalesce(p_active,active) where id=s.id; end if;
 return '{"ok":true}'; end $$;
create or replace function qv_staff_password(p_tok text,p_old text,p_new text) returns jsonb language plpgsql security definer set search_path=public,extensions as $$
declare u qv_staff:=qv_staff_by(p_tok); begin if u.pw_hash<>crypt(coalesce(p_old,''),u.pw_hash) then raise exception 'كلمة المرور الحالية غير صحيحة'; end if;
 if coalesce(length(p_new),0)<6 then raise exception 'كلمة المرور الجديدة 6 أحرف فأكثر'; end if; update qv_staff set pw_hash=crypt(p_new,gen_salt('bf')) where id=u.id; return '{"ok":true}'; end $$;

-- الصلاحيات: الدوال العامة فقط
do $$ declare f text; begin foreach f in array array['qv_rand(int)','qv_tok()','qv_ev(qv_events,boolean)','qv_staff_by(text)','qv_is_adm(qv_staff)','qv_in_scope(qv_staff,uuid)','qv_s(text)','qv_p(text)'] loop execute 'revoke execute on function '||f||' from public,anon,authenticated'; end loop; end $$;
do $$ declare f text; begin foreach f in array array['qv_public_stats()','qv_content_get()','qv_s_join(text,text,text)','qv_s_state(text)','qv_s_log(text,text,text,jsonb)','qv_s_family_new(text)','qv_p_link(text,text)','qv_p_state(text)','qv_p_log(text,text,text,jsonb)','qv_wall_post(text,text)','qv_staff_login(text,text)','qv_staff_dash(text)','qv_staff_event(text,uuid)','qv_staff_review(text,uuid,text,text)','qv_class_save(text,text,int)','qv_class_delete(text,uuid)','qv_student_reset(text,uuid)','qv_student_delete(text,uuid)','qv_content_set(text,jsonb)','qv_wall_moderate(text,uuid,text)','qv_staff_save(text,text,text,text,text,boolean)','qv_staff_password(text,text,text)'] loop execute 'grant execute on function '||f||' to anon,authenticated'; end loop; end $$;

create or replace function qv_class_update(p_tok text,p_id uuid,p_name text,p_target int,p_teacher uuid default null,p_set_teacher boolean default false) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); begin if not qv_in_scope(u,p_id) then raise exception 'لا صلاحية'; end if;
 if length(btrim(coalesce(p_name,'')))<2 then raise exception 'اكتبي اسم الفصل'; end if;
 if p_set_teacher and qv_is_adm(u) and p_teacher is not null and not exists(select 1 from qv_staff where id=p_teacher) then raise exception 'المعلمة غير موجودة'; end if;
 update qv_classes set name=btrim(p_name),target=greatest(1,coalesce(p_target,target)),teacher_id=case when p_set_teacher and qv_is_adm(u) then p_teacher else teacher_id end where id=p_id;
 return '{"ok":true}'; end $$;
create or replace function qv_staff_delete(p_tok text,p_user text) returns jsonb language plpgsql security definer set search_path=public as $$
declare u qv_staff:=qv_staff_by(p_tok); s qv_staff; begin if not qv_is_adm(u) then raise exception 'لا صلاحية'; end if;
 select * into s from qv_staff where username=lower(btrim(coalesce(p_user,''))); if s.id is null then raise exception 'الحساب غير موجود'; end if;
 if s.id=u.id then raise exception 'لا يمكنك حذف حسابك'; end if;
 delete from qv_staff where id=s.id; return '{"ok":true}'; end $$;
grant execute on function qv_class_update(text,uuid,text,int,uuid,boolean) to anon,authenticated;
grant execute on function qv_staff_delete(text,text) to anon,authenticated;


-- كل معلمة ترى جميع الفصول؛ الإنشاء والتعديل والحذف للإدارة
create or replace function qv_in_scope(u qv_staff,p_class uuid) returns boolean language sql stable security definer set search_path=public as $$ select u.id is not null and u.active $$;

-- تغيير كلمة المرور إلزاميًا عند أول دخول
alter table qv_staff add column if not exists must_change boolean not null default false;
-- حساب المنسقة الأول (اسم المستخدم: seada)
insert into qv_staff(username,name,role,pw_hash) select 'seada','سعدى متعب المطيري','coordinator',extensions.crypt(admin_pw,extensions.gen_salt('bf')) from _qcfg
 on conflict(username) do update set pw_hash=excluded.pw_hash,active=true,fails=0,locked_until=null;
drop table _qcfg;
select 'تم إعداد رحلة القيم بنجاح' as result;
