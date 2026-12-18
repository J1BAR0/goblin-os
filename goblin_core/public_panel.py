"""Loopback-bound owner panel with optional exact HTTPS proxy origin."""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime
from html import escape
import json
import logging
import os
from pathlib import Path
import secrets
from threading import Lock
import time
from urllib.parse import parse_qs, quote, urlsplit

import httpx
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from goblin_core.artifacts import write_private_json, write_private_text
from goblin_core.candidate_store import CandidateStore
from goblin_core.model_router import ModelRouterError
from goblin_core.public_experiments import PublicExperimentStore
from goblin_core.public_finding_report import PublicFindingReport
from goblin_core.public_model_planner import PublicModelPlanner, public_model_agent_options
from goblin_core.public_operator_terminal import PublicOperatorTerminal
from goblin_core.mcp_credentials import McpCredentialStore
from goblin_core.operator_auth import (
    hash_operator_password, new_session_secret, valid_operator_password_hash,
    verify_operator_password,
)
from goblin_core.public_setup import PublicSetupStore, _external_transport_allowlist, validate_setup
from goblin_core.public_watch_runner import PublicWatchRunner
from goblin_core.scope import canonical_endpoint, canonical_target_urls
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route


_LOGGER = logging.getLogger(__name__)
_COOKIE = "goblin_panel"
_SESSION_SECONDS = 8 * 60 * 60
_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}
_STYLE = """
:root{
  color-scheme:dark;
  font-family:Inter,"Aptos",ui-sans-serif,system-ui,-apple-system,sans-serif;
  --bg:#090e11;--surface:#111b1c;--line:#29403e;--ink:#ecf5ed;
  --muted:#99b0a7;--lime:#b8f47a;--mint:#78d7a5;--amber:#f6c678;
  background:var(--bg);color:var(--ink)
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;min-height:100vh;
  background:
    radial-gradient(ellipse 55% 44% at 77% -4%,rgba(60,121,89,.21),transparent 75%),
    radial-gradient(ellipse 42% 52% at 16% 88%,rgba(43,99,116,.1),transparent 80%),
    linear-gradient(90deg,rgba(255,255,255,.012) 1px,transparent 1px),
    #090e11;
  background-size:auto,auto,42px 42px,auto
}
a{color:var(--lime);text-decoration:none}
a:hover{text-decoration:underline}
button,input,textarea,select{font:inherit}
button,a,input,textarea,select{transition:background .18s,border-color .18s,color .18s,box-shadow .18s}
:focus-visible{outline:2px solid var(--lime);outline-offset:3px}
.shell{display:grid;grid-template-columns:248px minmax(0,1fr);min-height:100vh}
aside{
  min-width:0;position:sticky;top:0;align-self:start;height:100vh;padding:31px 19px 24px;
  display:flex;flex-direction:column;
  border-right:1px solid #28403d;
  background:linear-gradient(180deg,rgba(16,31,29,.97),rgba(8,16,18,.98) 70%);
  box-shadow:10px 0 35px rgba(0,0,0,.13)
}
aside:before{content:"";position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--lime),var(--mint),transparent)}
.brand{display:flex;align-items:center;gap:12px;color:#ecffe7;font-size:1.27rem;font-weight:900;letter-spacing:.12em;line-height:1}
.brand-mark{
  display:grid;place-items:center;width:43px;height:43px;flex:none;border-radius:12px;
  color:#12201a;font:900 1.37rem ui-monospace,monospace;letter-spacing:0;
  background:linear-gradient(145deg,#d8ff9f,#7ed8a1);
  box-shadow:0 0 0 1px rgba(212,255,194,.45),0 8px 23px rgba(122,223,148,.15)
}
.brand small{display:block;margin-top:7px;color:#82ad98;font-size:.59rem;font-weight:800;letter-spacing:.18em}
nav{display:grid;gap:5px;margin-top:50px}
nav a{
  display:flex;align-items:center;gap:12px;padding:13px 14px;
  border:1px solid transparent;border-radius:12px;
  color:#a8bdb3;font-size:.93rem;font-weight:650
}
nav a:before{content:"";width:6px;height:6px;flex:none;border:1.5px solid currentColor;border-radius:2px;opacity:.7}
nav a:hover{background:#182b28;color:#e9ffe4;text-decoration:none}
nav a.active{
  color:#dfffd6;background:linear-gradient(100deg,#224233,#1a352f);
  border-color:#315a45;box-shadow:inset 3px 0 var(--lime),0 8px 24px rgba(0,0,0,.13)
}
nav a.active:before{background:var(--lime);border-color:var(--lime);box-shadow:0 0 10px var(--lime)}
.sidebar-foot{
  margin-top:auto;padding:19px 13px 0;border-top:1px solid #263a36;
  color:#87a49a;font:700 .65rem ui-monospace,monospace;letter-spacing:.15em;line-height:1.7
}
.sidebar-foot strong{display:block;color:#c4edbf;font-size:.73rem;letter-spacing:.08em}
.sidebar-foot:before{content:"";display:inline-block;width:7px;height:7px;margin-right:8px;border-radius:50%;background:var(--lime);box-shadow:0 0 11px var(--lime)}
main{width:100%;min-width:0;max-width:1500px;padding:47px clamp(24px,4.4vw,76px) 55px}
.page-top{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.eyebrow,.edition-pill,.section-index{text-transform:uppercase;letter-spacing:.17em;font:800 .67rem ui-monospace,monospace}
.eyebrow{color:#91d6a5}
.edition-pill{color:#bcddbc;border:1px solid #42604c;background:#183026;padding:7px 10px;border-radius:999px}
h1{font-size:clamp(2.45rem,4.7vw,4.65rem);font-weight:850;letter-spacing:-.065em;line-height:1.03;margin:18px 0 13px}
h2{font-size:1.11rem;font-weight:780;letter-spacing:-.025em;margin:0 0 17px}
h3{font-size:.95rem}
p{color:#b7c9c0;line-height:1.62}
.lede{max-width:800px;margin:0 0 29px;font-size:1.04rem;color:#b8cbc0}
.lede a{white-space:nowrap;font-weight:700}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,310px),1fr));gap:17px;margin:28px 0}
.card{
  min-width:0;padding:25px;border:1px solid #2e4542;border-radius:18px;
  background:linear-gradient(154deg,rgba(23,39,37,.98),rgba(14,26,28,.98));
  box-shadow:inset 0 1px rgba(255,255,255,.035),0 15px 30px rgba(0,0,0,.1);
  overflow-wrap:anywhere
}
.grid .card{margin-bottom:0}
main>.card{margin-bottom:19px}
.metrics-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:13px;margin:29px 0 22px}
.metric-card{
  position:relative;min-height:138px;padding:22px 22px 18px;overflow:hidden;
  background:linear-gradient(150deg,#182b27,#101e1e 80%);
  border-color:#36574a
}
.metric-card:before{
  content:"";position:absolute;right:-22px;top:-24px;width:100px;height:100px;border-radius:50%;
  border:1px solid rgba(165,239,160,.11);box-shadow:0 0 0 22px rgba(149,217,152,.025)
}
.metric-card:after{content:"";position:absolute;left:22px;bottom:18px;width:28px;height:3px;border-radius:2px;background:var(--lime)}
.metric-card:nth-child(2):after{background:#83d9bc}
.metric-card:nth-child(3):after{background:#efbd77}
.metric-card:nth-child(4):after{background:#9fb0f4}
.metric-card .muted{font:750 .66rem ui-monospace,monospace;text-transform:uppercase;letter-spacing:.14em;color:#91af9e}
.metric{margin-top:16px;color:#f0ffe8;font-size:clamp(1.16rem,1.9vw,1.9rem);line-height:1.15;font-weight:850;letter-spacing:-.04em}
.muted{color:var(--muted);font-size:.84rem;line-height:1.5}
.row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:13px;padding:16px 0;border-bottom:1px solid #2c4240}
.row:last-child{border-bottom:0}
.row>div{min-width:0}
.row a{font-weight:680}
.badge{
  display:inline-flex;align-items:center;flex-shrink:0;white-space:nowrap;
  border:1px solid #4e7658;border-radius:999px;padding:7px 11px;
  color:#d0f3b9;background:rgba(111,172,107,.09);
  font:700 .68rem ui-monospace,monospace;letter-spacing:.04em
}
code{color:#c3edce;overflow-wrap:anywhere;font:600 .85em ui-monospace,monospace}
.login{max-width:470px;margin:10vh auto;padding:38px}
.login .brand{margin-bottom:30px}
.login input{display:block;width:100%;margin:12px 0 23px;padding:14px 15px;border:1px solid #4b6760;border-radius:10px;background:#0b1718;color:#fff}
button{
  border:1px solid #cefca2;border-radius:10px;
  background:linear-gradient(145deg,#d2ffa2,#abec7b);color:#172419;
  font-weight:800;padding:12px 18px;cursor:pointer;box-shadow:0 8px 18px rgba(149,225,117,.12)
}
button:hover{background:#e4ffbb;box-shadow:0 10px 24px rgba(149,225,117,.2)}
.danger{color:#ffbba5}
.footerbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:18px;margin-top:42px;padding-top:20px;border-top:1px solid #2a403b}
.footer{color:#80998e;font-size:.78rem}
.footerbar button{background:#152622;border-color:#46634d;color:#d6f2ca;box-shadow:none;padding:10px 15px}
.footerbar button:hover{background:#244030}
.setup-form{display:grid;gap:20px;max-width:850px;min-width:0}
.setup-form label{display:block;color:#e0f3e4;font-weight:700;margin-bottom:8px}
.setup-form input,.setup-form textarea,.setup-form select{
  display:block;width:100%;min-width:0;padding:13px 14px;border:1px solid #48645d;border-radius:10px;
  background:#0d191b;color:#f2fff2
}
.setup-form input:focus,.setup-form textarea:focus,.setup-form select:focus{border-color:var(--lime);box-shadow:0 0 0 3px rgba(184,244,122,.11)}
.setup-form textarea{min-height:120px;resize:vertical}
.setup-form input[type=checkbox]{display:inline-block;width:auto;margin-right:10px;accent-color:var(--lime)}
.setup-form .permission{display:flex;align-items:center;padding:17px;border:1px solid #3a5d48;border-radius:11px;background:#182a22}
.setup-form small{display:block;color:#91ab9d;margin-top:7px;line-height:1.5}
.wizard-intro{
  max-width:950px;margin-bottom:19px;padding:26px 29px;border:1px solid #4b7456;border-radius:17px;
  background:linear-gradient(130deg,#203f2e,#152b25 68%,#13211f);
  box-shadow:inset 0 1px rgba(210,255,189,.12),0 15px 35px rgba(0,0,0,.16)
}
.wizard-intro h2{font-size:1.55rem;margin:8px 0;letter-spacing:-.04em}
.wizard-intro p{margin:0;max-width:720px}
.wizard-map{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;max-width:950px;margin-bottom:22px}
.wizard-map span{
  padding:12px;border:1px solid #385749;border-radius:8px;background:#14251f;
  color:#aac9ae;font:700 .66rem ui-monospace,monospace;letter-spacing:.09em;text-transform:uppercase
}
.wizard-map b{color:var(--lime);margin-right:7px}
.setup-form{max-width:950px}
.wizard-section{
  padding:24px 27px 28px;border:1px solid #345345;border-radius:15px;
  background:linear-gradient(160deg,#172821,#101e1d)
}
.wizard-section-head{display:flex;align-items:flex-start;gap:15px;margin-bottom:20px}
.wizard-number{
  display:grid;place-items:center;flex:none;width:38px;height:38px;border-radius:10px;
  border:1px solid #83cc88;background:#234632;color:#d7ffbd;
  font:850 .8rem ui-monospace,monospace;box-shadow:0 0 18px rgba(122,211,132,.13)
}
.wizard-section h2{margin:0 0 3px;font-size:1.18rem}
.wizard-section-head p{margin:0;color:#98b4a3;font-size:.8rem}
.wizard-fields{display:grid;gap:18px}
.wizard-fields.two{grid-template-columns:repeat(2,minmax(0,1fr))}
.wizard-field{min-width:0}
.wizard-submit{display:flex;justify-content:flex-end;margin-top:18px}
.wizard-submit button{min-width:180px}
@media(max-width:700px){.wizard-map{grid-template-columns:repeat(2,minmax(0,1fr))}.wizard-fields.two{grid-template-columns:1fr}.wizard-section{padding:22px 18px}.wizard-submit button{width:100%}}
.hunt-control{
  display:flex;align-items:center;justify-content:space-between;gap:24px;flex-wrap:wrap;
  margin:20px 0;padding:22px 26px;border:1px solid #4e8060;border-radius:16px;
  background:linear-gradient(115deg,#214532,#12261f 60%,#10241e);
  box-shadow:inset 0 1px rgba(207,255,183,.12),0 16px 35px rgba(0,0,0,.2)
}
.hunt-control .section-index{color:#b6f190}
.hunt-control h2{margin:7px 0 6px;font-size:1.35rem;letter-spacing:-.03em}
.hunt-control p{margin:0;color:#b8d3bd;font-size:.86rem;line-height:1.5}
.hunt-control form{margin:0}
.hunt-control button{min-width:174px;padding:15px 21px;font-size:1rem;white-space:nowrap}
.hunt-control button:disabled{opacity:.65;cursor:wait;box-shadow:none}
.hunt-control .launch-note{margin-top:9px;color:#d6f5bb;font:700 .75rem ui-monospace,monospace}
@media(max-width:700px){.hunt-control form,.hunt-control button{width:100%}}
.arcade-card{
  position:relative;padding:27px 28px 25px;
  background:linear-gradient(145deg,#111e1a,#0d1715 62%,#101b18);
  border-color:#345947;overflow:hidden
}
.arcade-card:before{content:"";position:absolute;inset:0 0 auto;height:2px;background:linear-gradient(90deg,var(--lime),#54bf8c,transparent 75%)}
.discovery-scene:before{background:linear-gradient(90deg,#70d9ab,#b8f47a,transparent 75%)}
.arcade-heading{display:flex;align-items:flex-end;justify-content:space-between;gap:14px;flex-wrap:wrap}
.arcade-heading h2{margin:6px 0 0;font-size:1.35rem}
.section-index{color:#9bcaa9}
.arcade-card>p{max-width:720px;margin:13px 0 0;color:#a9c1b2;font-size:.9rem}
.arcade-card>.muted{font-size:.73rem}
.arcade-track{
  position:relative;height:220px;margin:22px 0 16px;overflow:hidden;isolation:isolate;
  border:1px solid #41634a;border-radius:11px;
  background:
    radial-gradient(circle at 10% 21%,rgba(190,245,146,.58) 0 1px,transparent 2px),
    radial-gradient(circle at 38% 42%,rgba(190,245,146,.4) 0 1px,transparent 2px),
    radial-gradient(circle at 65% 17%,rgba(190,245,146,.48) 0 1px,transparent 2px),
    radial-gradient(circle at 87% 32%,rgba(190,245,146,.42) 0 1px,transparent 2px),
    linear-gradient(90deg,rgba(159,235,154,.035) 1px,transparent 1px),
    linear-gradient(180deg,#12231d 0%,#152820 62%,#1a3023 100%);
  background-size:auto,auto,auto,auto,38px 38px,auto;
  box-shadow:inset 0 0 52px rgba(0,0,0,.42),0 12px 28px rgba(0,0,0,.2)
}
.arcade-track:before{
  content:attr(data-track-label);position:absolute;top:15px;left:17px;z-index:5;
  padding:6px 9px;border:1px solid rgba(175,240,151,.25);border-radius:5px;
  background:rgba(7,20,13,.78);color:#d2f5c2;
  font:800 .56rem ui-monospace,monospace;letter-spacing:.17em
}
.arcade-track:after{
  content:"";position:absolute;bottom:28px;left:0;right:0;height:86px;z-index:0;
  background:linear-gradient(180deg,rgba(72,117,76,.09),rgba(39,83,49,.5));
  clip-path:polygon(0 82%,8% 51%,17% 78%,28% 31%,39% 77%,51% 43%,63% 83%,75% 18%,87% 67%,94% 39%,100% 71%,100% 100%,0 100%)
}
.arcade-scanline{
  position:absolute;inset:0;z-index:1;pointer-events:none;
  background:repeating-linear-gradient(0deg,transparent 0 6px,rgba(3,12,8,.14) 7px 8px)
}
.arcade-ground{
  position:absolute;bottom:0;width:100%;height:30px;z-index:2;
  border-top:5px solid #9ee665;
  background:
    repeating-linear-gradient(90deg,rgba(29,62,37,.5) 0 2px,transparent 2px 17px),
    repeating-linear-gradient(90deg,#25422d 0 18px,#193824 18px 36px);
  box-shadow:0 -5px 18px rgba(131,228,106,.1)
}
.arcade-track.moving .arcade-ground{animation:ground-scroll .72s linear infinite}
.arcade-runner{
  position:absolute;left:calc(2% + var(--stage)*15%);bottom:25px;width:80px;height:100px;z-index:4;
  filter:drop-shadow(0 8px 7px rgba(0,0,0,.35));transition:left .65s steps(5,end)
}
.arcade-runner:after{
  content:"";position:absolute;left:18%;right:18%;bottom:-8px;height:8px;border-radius:50%;
  background:rgba(2,9,5,.62);filter:blur(2px);z-index:-1
}
.arcade-runner svg,.arcade-foe svg{display:block;width:100%;height:100%;image-rendering:pixelated}
.arcade-track.moving .arcade-runner{left:22%;animation:goblin-strike-jump 1.6s linear infinite}
.arcade-runner.celebrate{animation:goblin-hop 1.15s steps(5,end) 2}
.arcade-runner.moving .sword{animation:sword-strike 1.6s steps(4,end) infinite}
.arcade-runner.celebrate .sword{animation:sword-strike .55s steps(3,end) 2}
.sword{transform-origin:27px 24px}
.arcade-foe{
  position:absolute;left:calc(57% + var(--foe)*14%);bottom:24px;width:52px;height:78px;z-index:3;
  filter:drop-shadow(0 7px 5px rgba(0,0,0,.35))
}
.arcade-track.moving .arcade-foe{
  left:105%;animation:foe-approach 4.8s linear infinite;
  animation-delay:calc(var(--foe)*-1.6s)
}
.arcade-track.moving .arcade-foe svg{animation:foe-step .38s steps(2,end) infinite}
.arcade-track.moving .arcade-foe:after{
  content:"";position:absolute;inset:10px -5px 1px;border-radius:50%;
  border:2px solid #c8ff88;opacity:0;box-shadow:0 0 15px #b8f47a;
  animation:foe-spark 4.8s linear infinite;animation-delay:calc(var(--foe)*-1.6s)
}
.arcade-track.running .arcade-live-dot{animation:live-pulse 1.3s ease-in-out infinite}
.arcade-live-dot{
  position:absolute;top:22px;right:20px;width:7px;height:7px;z-index:5;
  border-radius:50%;background:#b8f47a;box-shadow:0 0 0 4px rgba(184,244,122,.12),0 0 14px #b8f47a
}
.arcade-track.still .arcade-live-dot{background:#82988c;box-shadow:none}
.arcade-track.celebrate .arcade-foe{opacity:.35;transform:translateY(18px) rotate(90deg)}
@keyframes ground-scroll{to{background-position:-36px 0,-36px 0}}
/* Three skeletons are staggered by one 1.6s runner cycle. At 19% the sword
   meets the next skeleton; the jump follows its collapse and clears the body. */
@keyframes goblin-strike-jump{
  0%,26%,76%,100%{transform:translateY(0) rotate(0)}
  29%{transform:translateY(-7px) rotate(-2deg)}
  43%{transform:translateY(-49px) rotate(-4deg)}
  56%{transform:translateY(-48px) rotate(2deg)}
  69%{transform:translateY(-16px) rotate(3deg)}
}
@keyframes goblin-hop{45%{transform:translateY(-39px)}}
@keyframes sword-strike{
  0%,10%,33%,100%{transform:rotate(0)}
  14%{transform:rotate(-19deg)}
  19%,24%{transform:rotate(89deg) translateX(3px)}
}
@keyframes foe-approach{
  0%{left:105%;transform:rotate(0);opacity:0}
  4%,70%{opacity:1}
  70%{left:40%;transform:rotate(0)}
  73%{left:30%;transform:rotate(0)}
  77%{left:27%;transform:rotate(84deg);opacity:1}
  82%{left:22%;transform:rotate(88deg);opacity:1}
  89%{left:2%;transform:rotate(88deg);opacity:1}
  95%{left:-12%;transform:rotate(88deg);opacity:0}
  100%{left:-12%;transform:rotate(0);opacity:0}
}
@keyframes foe-step{50%{transform:translateY(-3px)}}
@keyframes foe-spark{
  0%,71%,77%,100%{opacity:0;transform:scale(.5)}
  73%,75%{opacity:.95;transform:scale(1.15)}
}
@keyframes live-pulse{50%{opacity:.45;box-shadow:0 0 0 8px rgba(184,244,122,.05),0 0 8px #b8f47a}}
.arcade-steps{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;padding:0;margin:0;list-style:none;counter-reset:step}
.arcade-steps.tool-steps{grid-template-columns:repeat(var(--tool-count,2),minmax(0,1fr))}
.arcade-steps li{
  counter-increment:step;min-width:0;padding:12px 10px;border:1px solid #3c5960;border-radius:9px;
  color:#afc3bf;background:rgba(9,21,28,.45);font-size:.71rem;line-height:1.35;overflow-wrap:break-word
}
.arcade-steps li:before{content:"0" counter(step);display:block;margin-bottom:8px;color:#6f9d9b;font:800 .62rem ui-monospace,monospace;letter-spacing:.1em}
.tool-checkpoints{margin-top:18px;padding-top:18px;border-top:1px solid #31543b}
.tool-checkpoints h3{margin:7px 0 10px;font-size:1.05rem;color:#e6fbd8}
.arcade-steps li.cleared{border-color:#6b9a75;color:#e0f7d1;background:rgba(112,172,110,.095)}
.arcade-steps li.cleared:before{color:var(--lime)}
.arcade-steps li.blocked{border-color:#ad675d;color:#ffd0c6}
.arcade-steps li.blocked:before{color:#ff9c85}
@media(max-width:1100px){
  .metrics-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .arcade-steps{grid-template-columns:repeat(3,minmax(0,1fr))}
  .arcade-steps.tool-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:700px){
  .shell{grid-template-columns:minmax(0,1fr)}
  aside{position:relative;height:auto;padding:18px 18px 10px;border-right:0;border-bottom:1px solid #29433d}
  .brand{font-size:1.04rem}.brand-mark{width:36px;height:36px;font-size:1.1rem}
  .sidebar-foot{display:none}
  nav{display:flex;gap:4px;margin:20px -5px 0;overflow-x:auto;white-space:nowrap;padding:0 5px 7px;scrollbar-width:thin}
  nav a{padding:9px 10px;font-size:.77rem}
  nav a:before{display:none}
  main{padding:28px 18px 35px}
  h1{margin-top:13px}
  .grid{margin:22px 0}
  .arcade-card{padding:22px 17px}
  .arcade-track{height:180px}
  .arcade-runner{width:62px;height:78px}
  .arcade-foe{width:38px;height:57px}
  .arcade-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
  .arcade-steps.tool-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
  .arcade-steps li:last-child:nth-child(odd){grid-column:span 2}
}
@media(max-width:420px){
  nav{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:5px;overflow:visible;white-space:normal;margin:17px 0 0;padding:0 0 7px}
  nav a{min-width:0;justify-content:center;padding:9px 7px;font-size:.73rem}
  nav a:nth-child(4){grid-column:span 2}
  .edition-pill{font-size:.57rem;padding:6px 8px}
  .metrics-grid{gap:9px}
  .metric-card{min-height:116px;padding:17px 14px}
  .metric-card:after{left:14px;bottom:14px}
  .metric{font-size:1.12rem}
  .arcade-track{height:165px}
  .arcade-runner{width:55px;height:69px}
  .arcade-foe{width:34px;height:51px}
}
.terminal-surface{border:1px solid #397357;border-radius:16px;background:#07110e;box-shadow:inset 0 0 45px rgba(19,72,41,.2),0 18px 40px rgba(0,0,0,.19);overflow:hidden}
.terminal-bar{display:flex;align-items:center;gap:8px;padding:13px 17px;border-bottom:1px solid #28513c;background:linear-gradient(90deg,#172c21,#112119);color:#d9f8cc;font:800 .76rem ui-monospace,monospace;letter-spacing:.05em}
.terminal-dot{width:8px;height:8px;border-radius:50%;background:#8bd67d;box-shadow:0 0 9px #8bd67d}
.terminal-dot:nth-child(2){background:#e9bf7b;box-shadow:none}
.terminal-dot:nth-child(3){background:#6ca89b;box-shadow:none;margin-right:9px}
.terminal-screen{height:min(52vh,480px);min-height:320px;padding:22px;overflow-y:auto;overscroll-behavior:contain;scrollbar-color:#4c9d69 #0a1a12}
.terminal-exchange{padding:0 0 18px;margin:0 0 18px;border-bottom:1px solid #203f30}
.terminal-exchange:last-child{border-bottom:0;margin-bottom:0;padding-bottom:0}
.terminal-prompt{color:#a4e792;font:750 .75rem ui-monospace,monospace;letter-spacing:.04em}
.terminal-question{color:#f2ffe7;margin:7px 0 12px;font:700 .88rem/1.5 ui-monospace,monospace;white-space:pre-wrap}
.terminal-answer{color:#c2d7c8;font:500 .88rem/1.65 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:0}
.terminal-compose{margin:0;padding:18px;border-top:1px solid #28513c;background:#0d1c15}
.terminal-compose textarea{min-height:88px;background:#07110e;color:#e9ffe6;font:500 .9rem/1.5 ui-monospace,monospace}
.terminal-actions{display:flex;flex-wrap:wrap;gap:10px}
.terminal-actions button:nth-child(2){background:#1b3228;color:#d8f5d1;border-color:#4a815e;box-shadow:none}
.terminal-actions button:disabled{opacity:.42;cursor:not-allowed;box-shadow:none}
.terminal-plan-drawer{margin-top:18px}
.terminal-plan-drawer summary{cursor:pointer;color:#d8f5d1;font-weight:800}
.terminal-plan-drawer[open] summary{margin-bottom:14px}
.audit-metrics{grid-template-columns:repeat(3,minmax(0,1fr))}
.audit-meta{font:600 .73rem ui-monospace,monospace;color:#9db9a6;overflow-wrap:anywhere}
.audit-empty{border:1px dashed #42654b;border-radius:10px;padding:16px;color:#aac4ae}
@media(max-width:700px){.audit-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:420px){.audit-metrics{grid-template-columns:minmax(0,1fr)}.terminal-screen{height:390px;min-height:280px;padding:15px}.terminal-compose{padding:14px}}
@media(prefers-reduced-motion:reduce){
  html{scroll-behavior:auto}
  *,*:before,*:after{animation:none!important;transition:none!important}
  .arcade-track.moving .arcade-foe{left:calc(53% + var(--foe)*14%)}
}
"""


_GOBLIN_SPRITE = """
<svg viewBox='0 -4 32 36' shape-rendering='crispEdges' aria-hidden='true'>
<path d='M0 8H2V9H4V10H9V15H5V13H3V11H1Z' fill='#285d35'/>
<path d='M1 9H3V10H5V11H8V14H5V12H3V11H2Z' fill='#8fdd72'/>
<path d='M32 8H30V9H28V10H23V15H27V13H29V11H31Z' fill='#285d35'/>
<path d='M31 9H29V10H27V11H24V14H27V12H29V11H30Z' fill='#8fdd72'/>
<rect x='8' y='5' width='17' height='16' fill='#235b35'/>
<rect x='9' y='6' width='15' height='14' fill='#80cf64'/>
<rect x='10' y='7' width='12' height='3' fill='#a2e77c'/>
<path d='M8 7H26V5H22V3H20V1H18V-1H16V-4H14V-1H13V1H12V3H10V5H8Z' fill='#163c2a'/>
<rect x='8' y='6' width='18' height='2' fill='#2e7140'/>
<rect x='10' y='6' width='13' height='1' fill='#b7ef83'/>
<rect x='15' y='2' width='2' height='1' fill='#5ca758'/>
<rect x='12' y='10' width='3' height='3' fill='#fff4c9'/>
<rect x='18' y='10' width='3' height='3' fill='#fff4c9'/>
<rect x='13' y='11' width='1' height='2' fill='#163626'/>
<rect x='19' y='11' width='1' height='2' fill='#163626'/>
<rect x='15' y='14' width='3' height='2' fill='#66ad54'/>
<rect x='13' y='18' width='7' height='1' fill='#255334'/>
<rect x='6' y='21' width='20' height='7' fill='#254c3b'/>
<rect x='9' y='21' width='14' height='7' fill='#9c6142'/>
<rect x='10' y='22' width='11' height='2' fill='#b67a53'/>
<rect x='10' y='25' width='13' height='2' fill='#604333'/>
<rect x='15' y='25' width='3' height='2' fill='#f0c976'/>
<rect x='5' y='22' width='4' height='5' fill='#659c50'/>
<rect x='23' y='22' width='4' height='5' fill='#659c50'/>
<rect x='9' y='28' width='5' height='4' fill='#3d3029'/>
<rect x='19' y='28' width='5' height='4' fill='#3d3029'/>
<rect x='10' y='28' width='3' height='1' fill='#81513a'/>
<rect x='20' y='28' width='3' height='1' fill='#81513a'/>
<g class='sword'>
<rect x='27' y='4' width='3' height='19' fill='#a7d1d4'/>
<rect x='28' y='5' width='1' height='16' fill='#f2fbec'/>
<rect x='26' y='3' width='2' height='2' fill='#e6fff2'/>
<rect x='24' y='22' width='8' height='2' fill='#e1b95e'/>
<rect x='27' y='24' width='3' height='6' fill='#704a32'/>
<rect x='27' y='28' width='3' height='1' fill='#e1b95e'/>
</g>
</svg>
"""
_SKELETON_SPRITE = """
<svg viewBox='0 0 24 32' shape-rendering='crispEdges' aria-hidden='true'>
<rect x='5' y='3' width='14' height='12' fill='#bfcab9'/>
<rect x='6' y='4' width='12' height='10' fill='#f0f3df'/>
<rect x='8' y='8' width='3' height='3' fill='#24352e'/>
<rect x='14' y='8' width='3' height='3' fill='#24352e'/>
<rect x='11' y='11' width='3' height='2' fill='#adc0aa'/>
<rect x='9' y='14' width='6' height='2' fill='#d8e2ce'/>
<rect x='10' y='16' width='4' height='9' fill='#ebefdc'/>
<rect x='5' y='17' width='14' height='2' fill='#d8e2ce'/>
<rect x='6' y='20' width='12' height='2' fill='#d8e2ce'/>
<rect x='4' y='18' width='2' height='9' fill='#ebefdc'/>
<rect x='18' y='18' width='2' height='9' fill='#ebefdc'/>
<rect x='3' y='25' width='3' height='2' fill='#d8e2ce'/>
<rect x='18' y='25' width='3' height='2' fill='#d8e2ce'/>
<rect x='8' y='24' width='3' height='7' fill='#ebefdc'/>
<rect x='14' y='24' width='3' height='7' fill='#ebefdc'/>
<rect x='7' y='30' width='4' height='2' fill='#d8e2ce'/>
<rect x='14' y='30' width='4' height='2' fill='#d8e2ce'/>
</svg>
"""


def _arcade_track(*, state: str, label: str, stage: int) -> str:
    """Animate decorative obstacles while saved checkpoint cards carry the facts."""
    moving = state in {"running", "patrol"}
    foes = "".join(
        f"<div class='arcade-foe' style='--foe:{index}'>{_SKELETON_SPRITE}</div>"
        for index in range(3)
    )
    return (
        f"<div class='arcade-track {'moving' if moving else 'still'} {state}' "
        f"data-track-label='{escape(label)}' aria-hidden='true'>"
        "<div class='arcade-scanline'></div><div class='arcade-ground'></div>"
        f"<span class='arcade-live-dot'></span>{foes}"
        f"<div class='arcade-runner {state} {'moving' if moving else ''}' style='--stage:{stage}'>"
        f"{_GOBLIN_SPRITE}</div></div>"
    )


def _progress_scene(config: dict | None, latest: dict | None, *, fingerprint: str | None, runs: list[dict]) -> str:
    """Keep the watch scene moving while retaining persisted milestone labels."""
    if config and latest and latest.get("setup_fingerprint") != fingerprint:
        latest = None
    status = str(latest.get("status") or "") if latest else ""
    summary = latest.get("summary") if latest else None
    summary = summary if isinstance(summary, dict) else {}
    candidate_advanced = bool(summary.get("candidates") or summary.get("validated"))
    signal = bool(
        summary.get("metadata_pending") or summary.get("content_pending")
        or candidate_advanced
    )
    tool_running = fingerprint is not None and any(
        run.get("setup_fingerprint") == fingerprint and run.get("status") == "RUNNING"
        for run in runs
    )
    milestones = (
        ("Targets set", bool(config)),
        ("Loop started", latest is not None),
        ("Loop completed", status == "COMPLETED"),
        ("Change signal", signal),
        ("Candidate saved", candidate_advanced),
    )
    stage = max((index for index, (_, done) in enumerate(milestones, 1) if done), default=0)
    steps = "".join(
        f"<li class='{'cleared' if done else 'blocked' if index == 3 and status in {'FAILED', 'INTERRUPTED'} else 'waiting'}'>"
        f"{escape(label)} · {'done' if done else 'failed' if index == 3 and status in {'FAILED', 'INTERRUPTED'} else 'waiting'}</li>"
        for index, (label, done) in enumerate(milestones, 1)
    )
    cycle_label = (
        "Tool running" if tool_running else
        "Watch running" if status == "RUNNING" else
        "Latest watch completed" if status == "COMPLETED" else
        "Latest watch failed" if status in {"FAILED", "INTERRUPTED"} else
        "Waiting for the first watch loop"
    )
    state = "running" if tool_running or status == "RUNNING" else (
        "patrol" if config and status == "COMPLETED" else "idle"
    )
    track_label = (
        "ACTIVE TOOL RUN" if tool_running else
        "ACTIVE WATCH" if status == "RUNNING" else
        "PATROL / NEXT WATCH SCHEDULED" if state == "patrol" else
        "WATCH PAUSED" if status in {"FAILED", "INTERRUPTED"} else
        "READY FOR FIRST WATCH"
    )
    return (
        "<section class='card arcade-card watch-scene'><div class='arcade-heading'>"
        f"<div><span class='section-index'>01 / OPERATOR RUNTIME</span><h2>Goblin run trail</h2></div><span class='badge'>{escape(cycle_label)}</span></div>"
        "<p>One Goblin strikes each skeleton, then jumps over it as a recorded loop progresses.</p>"
        f"{_arcade_track(state=state, label=track_label, stage=stage)}"
        f"<ol class='arcade-steps'>{steps}</ol>"
        f"{_tool_progress_scene(fingerprint, runs)}"
        "<p class='muted'>Motion is illustrative. Watch and tool checkpoints show saved outcomes and refresh every 15 seconds.</p>"
        "</section>"
    )


def _hunt_control(config: dict | None, *, pending: bool, notice: str | None) -> str:
    message = (
        "Manual hunt requested. The saved run status appears below."
        if notice == "started" else
        "A manual hunt is already starting or running."
        if notice == "busy" else ""
    )
    notice_html = f"<p class='launch-note' role='status'>{message}</p>" if message else ""
    action = (
        "<form method='post' action='/hunt-now'>"
        f"<button type='submit'{' disabled' if pending else ''}>"
        f"{'Hunt running' if pending else 'Hunt now'} &rarr;</button></form>"
        if config else "<a class='badge' href='/setup'>Set up targets &rarr;</a>"
    )
    return (
        "<section class='hunt-control' aria-label='Manual hunt control'>"
        "<div><span class='section-index'>MANUAL CONTROL / BOUNDED RUN</span>"
        "<h2>Start on your terms.</h2>"
        "<p>Launch one scoped watch cycle now. The scheduled cadence resumes from this run. "
        "Tool and proof steps remain owner reviewed.</p>"
        f"{notice_html}</div>{action}</section>"
    )


def _tool_progress_scene(fingerprint: str | None, runs: list[dict]) -> str:
    """Add recorded tool checkpoints to the one Goblin scene."""
    latest: dict[str, dict] = {}
    for run in runs:
        if run.get("setup_fingerprint") == fingerprint and run.get("tool") not in latest:
            latest[run["tool"]] = run
    header = (
        "<div class='tool-checkpoints'><span class='section-index'>02 / RECORDED TOOL WORK</span>"
        "<h3>Tool checkpoints</h3>"
    )
    if not latest:
        return (
            header
            + "<p class='audit-empty'>No tool execution recorded for this setup. "
            "<a href='/audit'>Inspect the run audit</a>.</p></div>"
        )
    labels = {
        "rustscan": "RustScan ports", "ffuf": "ffuf routes",
        "gau": "GAU archive", "waybackurls": "Waybackurls archive",
        "baseline_control": "Baseline control", "burp": "Burp replay",
        "dalfox": "Dalfox XSS", "xssfinder": "XSSFinder",
        "ghauri": "Ghauri SQLi", "interactsh": "Interactsh OOB",
    }
    checkpoints = tuple(reversed(tuple(latest.items())[:4]))
    steps = "".join(
        f"<li class='{'cleared' if item['status'] == 'COMPLETED' else 'blocked' if item['status'] in {'FAILED', 'INTERRUPTED'} else 'waiting'}'>"
        f"{escape(labels.get(tool, tool.replace('_', ' ').title()))} · {escape(str(item['status']).lower())}</li>"
        for tool, item in checkpoints
    )
    recent_target = next(
        (run.get("target_url") for run in runs if run.get("setup_fingerprint") == fingerprint),
        None,
    )
    target_note = (
        f"<p class='muted'>Latest target: <code>{escape(str(recent_target))}</code></p>"
        if recent_target else ""
    )
    return (
        header
        + "<p class='muted'>Only saved executions appear here. "
        "<a href='/audit'>Run audit</a> shows exact work counts and errors.</p>"
        + f"<ol class='arcade-steps tool-steps' style='--tool-count:{len(checkpoints)}'>{steps}</ol>"
        + target_note + "</div>"
    )

class PanelAuthStore:
    """Separate operator password and short-lived browser sessions."""

    def __init__(self, root: Path | str) -> None:
        path = Path(root).expanduser()
        if path.is_symlink():
            raise ValueError("Panel auth root cannot be a symlink")
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.chmod(0o700)
        self.root = path.resolve()
        self.password_path = self.root / "operator-password.json"
        self.secret_path = self.root / "session-secret"
        if self.password_path.is_symlink() or self.secret_path.is_symlink():
            raise ValueError("Panel auth files cannot be symlinks")

    def set_password(self, password: str) -> None:
        encoded = hash_operator_password(password)
        # Revoke old sessions first, even if the password update is interrupted.
        write_private_text(self.secret_path, new_session_secret() + "\n")
        write_private_json(self.password_path, {"version": 1, "hash": encoded})

    def _state(self) -> tuple[str, str] | None:
        if self.password_path.is_symlink() or self.secret_path.is_symlink():
            return None
        try:
            data = json.loads(self.password_path.read_text(encoding="utf-8"))
            secret = self.secret_path.read_text(encoding="utf-8").strip()
        except (OSError, ValueError):
            return None
        encoded = data.get("hash") if isinstance(data, dict) and data.get("version") == 1 else None
        if not isinstance(encoded, str) or not valid_operator_password_hash(encoded) or len(secret) < 48:
            return None
        return encoded, secret

    def is_configured(self) -> bool:
        return self._state() is not None

    def verify_password(self, password: str) -> bool:
        state = self._state()
        return bool(state and verify_operator_password(password, state[0]))

    def issue_session(self) -> str:
        state = self._state()
        if state is None:
            raise ValueError("Operator password is not configured")
        payload = f"{int(time.time())}.{secrets.token_urlsafe(16)}"
        mac = hmac.new(state[1].encode(), payload.encode(), hashlib.sha256).hexdigest()
        return f"{payload}.{mac}"

    def verify_session(self, token: str | None) -> bool:
        state = self._state()
        if state is None or not isinstance(token, str) or len(token) > 256:
            return False
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            issued = int(parts[0])
        except ValueError:
            return False
        age = int(time.time()) - issued
        if age < -30 or age > _SESSION_SECONDS:
            return False
        payload = ".".join(parts[:2])
        expected = hmac.new(state[1].encode(), payload.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(parts[2], expected)


def _html(body: str, *, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>Goblin Operator</title><style>{_STYLE}</style></head><body>{body}</body></html>",
        status_code=status, headers=_HEADERS,
    )


def _layout(title: str, content: str, *, active: str, status: int = 200) -> HTMLResponse:
    nav = "".join(
        f"<a href='{path}' class='{'active' if active == path else ''}'>{label}</a>"
        for path, label in (
            ("/", "Operations"), ("/terminal", "Terminal"), ("/audit", "Run audit"),
            ("/targets", "Targets"), ("/candidates", "Candidates"),
            ("/investigations", "Investigations"), ("/findings", "Findings"),
            ("/system", "System"),
        )
    )
    return _html(
        "<div class='shell'><aside><div class='brand'><span class='brand-mark' aria-hidden='true'>G</span>"
        "<span>GOBLIN<small>OPERATOR CONSOLE</small></span></div>"
        f"<nav aria-label='Primary'>{nav}</nav>"
        "<div class='sidebar-foot'>OWNER WORKSPACE<strong>PORTABLE / 2.0</strong></div></aside>"
        "<main><div class='page-top'><span class='eyebrow'>Portable edition · owner console</span>"
        "<span class='edition-pill'>LOCAL FIRST</span></div>"
        f"<h1>{escape(title)}</h1>{content}<div class='footerbar'>"
        "<div class='footer'>Status changes are review leads, not vulnerability proof.</div>"
        "<form method='post' action='/logout'><button type='submit'>Lock panel</button></form>"
        "</div></main></div>",
        status=status,
    )


def _loopback_host(host: str) -> bool:
    if not host or not host.isascii() or host != host.strip():
        return False
    try:
        parsed = urlsplit("http://" + host)
        return (
            parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            and parsed.username is None and parsed.password is None
            and not parsed.path and not parsed.query and not parsed.fragment
            and (parsed.port is None or 1 <= parsed.port <= 65535)
        )
    except ValueError:
        return False


class PanelHostMiddleware:
    """Accept loopback Host or one explicitly configured external HTTPS authority."""

    def __init__(self, app: object, external_hosts: frozenset[str]) -> None:
        self.app = app
        self.external_hosts = external_hosts

    async def __call__(self, scope: dict, receive: object, send: object) -> None:
        if scope["type"] == "http":
            hosts = [value for key, value in scope.get("headers", []) if key.lower() == b"host"]
            try:
                host = hosts[0].decode("ascii")
            except (IndexError, UnicodeDecodeError):
                host = ""
            if len(hosts) != 1 or (
                host.lower() not in self.external_hosts and not _loopback_host(host)
            ):
                response = Response("Misdirected request", status_code=421, media_type="text/plain")
                await response(scope, receive, send)
                return
        elif scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 4403})
            return
        await self.app(scope, receive, send)


def _origin_ok(
    request: Request, *, external_hosts: frozenset[str], external_origins: frozenset[str],
) -> bool:
    host = request.headers.get("host", "").lower()
    expected = external_origins if host in external_hosts else {f"http://{host}"}
    origin = request.headers.get("origin")
    if origin in expected:
        return True
    # Chromium sends Origin: null for a same-origin form under no-referrer.
    # Fetch Metadata is browser-controlled; a cross-site form remains denied.
    return (
        origin == "null"
        and request.headers.get("sec-fetch-site") == "same-origin"
        and request.headers.get("sec-fetch-mode") == "navigate"
    )


async def _form(request: Request, *, max_bytes: int = 8192) -> dict[str, str] | None:
    body = await request.body()
    if len(body) > max_bytes or request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
        return None
    try:
        values = parse_qs(body.decode("utf-8"), strict_parsing=True, max_num_fields=128)
    except (UnicodeError, ValueError):
        return None
    return {key: value[0] for key, value in values.items() if len(value) == 1}


def _scope_entries(raw: str, *, label: str) -> list[dict[str, object]]:
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if len(lines) > 64:
        raise ValueError(f"{label} accepts at most 64 entries")
    entries: list[dict[str, object]] = []
    for line in lines:
        if len(line) > 2048:
            raise ValueError(f"{label} entry is too long")
        if line.startswith("cidr:"):
            parts = line[5:].split()
            if len(parts) == 1:
                network, scheme, port, path = parts[0], "https", "-", "/"
            elif len(parts) == 2 and parts[1].startswith("/"):
                network, scheme, port, path = parts[0], "https", "-", parts[1]
            elif len(parts) == 4:
                network, scheme, port, path = parts
            else:
                raise ValueError(f"{label} CIDR must be 'cidr:network [path]' or 'cidr:network scheme port path'")
            entry: dict[str, object] = {"cidr": network, "scheme": scheme, "path": path}
            if port != "-":
                if not port.isdecimal():
                    raise ValueError(f"{label} CIDR port must be a number or -")
                entry["port"] = int(port)
        elif "://" in line:
            canonical_endpoint(line)
            parsed = urlsplit(line)
            entry = {"host": parsed.hostname, "scheme": parsed.scheme, "path": parsed.path or "/"}
            if parsed.port is not None:
                entry["port"] = parsed.port
        else:
            entry = {"host": line, "scheme": "https", "path": "/"}
        canonical_target_urls(entry)
        entries.append(entry)
    return entries


def _scope_lines(entries: list[dict[str, object]]) -> str:
    lines: list[str] = []
    for entry in entries:
        if "cidr" not in entry:
            lines.append(canonical_target_urls(entry)[0])
            continue
        network = str(entry["cidr"])
        scheme = str(entry.get("scheme", "https"))
        port = entry.get("port")
        path = str(entry.get("path", "/"))
        if scheme == "https" and port is None:
            lines.append(f"cidr:{network}" + (f" {path}" if path != "/" else ""))
        else:
            lines.append(f"cidr:{network} {scheme} {port if port is not None else '-'} {path}")
    return '\n'.join(lines)


def _setup_values(record: dict | None) -> dict[str, str]:
    config = record["configuration"] if record else {}
    model = config.get("model") or {"provider": "external_mcp"}
    return {
        "authorization_reference": str(config.get("authorization_reference") or ""),
        "targets": _scope_lines(config.get("source_targets") or []),
        "exclusions": _scope_lines(config.get("source_exclusions") or []),
        "interval_seconds": str(config.get("interval_seconds") or 3600),
        "max_requests_per_cycle": str(config.get("max_requests_per_cycle") or 1),
        "watch_mode": "content" if config.get("watch_content") else "head",
        "model_provider": str(model.get("provider") or "external_mcp"),
        "model_base_url": str(model.get("base_url") or ""),
        "model_name": str(model.get("model_name") or ""),
        "api_key_env": str(model.get("api_key_env") or ""),
    }


def _setup_source(values: dict[str, str]) -> dict:
    provider = values.get("model_provider", "external_mcp")
    model: dict[str, str] = {"provider": provider}
    if provider in {"ollama_native", "openai_compat"}:
        model["base_url"] = values.get("model_base_url", "").strip()
        model["model_name"] = values.get("model_name", "").strip()
        if provider == "openai_compat":
            model["api_key_env"] = values.get("api_key_env", "").strip()
    watch_mode = values.get("watch_mode", "head")
    if watch_mode not in {"head", "content"}:
        raise ValueError("Unsupported watch mode")
    source = {
        "schema_version": 1,
        "watch_content": watch_mode == "content",
        "targets": _scope_entries(values.get("targets", ""), label="Targets"),
        "exclusions": _scope_entries(values.get("exclusions", ""), label="Exclusions"),
        "interval_seconds": int(values.get("interval_seconds", "")),
        "max_requests_per_cycle": int(values.get("max_requests_per_cycle", "")),
        "model": model,
    }
    note = values.get("authorization_reference", "").strip()
    if note:
        source["authorization_reference"] = note
    return source


def _setup_form(values: dict[str, str], *, error: str | None = None) -> str:
    def field(name: str, label: str, hint: str = "", *, multiline: bool = False) -> str:
        value = escape(values.get(name, ""), quote=True)
        required = " required" if name in {
            "interval_seconds", "max_requests_per_cycle",
        } else ""
        control = (
            f"<textarea id='{name}' name='{name}' rows='4'>{value}</textarea>"
            if multiline else f"<input id='{name}' name='{name}' value='{value}'{required}>"
        )
        return f"<div class='wizard-field'><label for='{name}'>{label}</label>{control}<small>{hint}</small></div>"

    def section(number: str, title: str, hint: str, body: str) -> str:
        return (
            "<section class='wizard-section'>"
            f"<div class='wizard-section-head'><span class='wizard-number'>{number}</span>"
            f"<div><h2>{title}</h2><p>{hint}</p></div></div>"
            f"<div class='wizard-fields'>{body}</div></section>"
        )

    options = "".join(
        f"<option value='{provider}'{' selected' if values.get('model_provider') == provider else ''}>{label}</option>"
        for provider, label in (
            ("external_mcp", "External MCP client (Codex, Claude Code, or another MCP host)"),
            ("ollama_native", "Local Ollama adapter"),
            ("openai_compat", "Hosted OpenAI-compatible adapter"),
        )
    )
    message = f"<p class='danger' role='alert'>{escape(error)}</p>" if error else ""
    scope = (
        field("targets", "Domains and IPs to watch",
              "One exact domain or IP per line. Full HTTP(S) URLs may include a path or port. Up to 64 entries; /24 ranges are rejected.",
              multiline=True)
        + field("exclusions", "Excluded paths or small ranges",
                "Optional. Exclusions must stay inside a saved target.", multiline=True)
        + field("authorization_reference", "Permission note",
                "Optional reference for your own records. Do not paste credentials.")
    )
    boundaries = (
        "<div class='wizard-fields two'>"
        + field("interval_seconds", "Watch interval in seconds", "60 to 86400; Hunt now can launch a cycle between scheduled runs.")
        + field("max_requests_per_cycle", "Maximum requests per cycle", "1 to 64; extra targets rotate into later cycles.")
        + "</div>"
        + "<div class='wizard-field'><label for='watch_mode'>Watch mode</label><select id='watch_mode' name='watch_mode'>"
        + f"<option value='head'{' selected' if values.get('watch_mode', 'head') == 'head' else ''}>HEAD status and response metadata</option>"
        + f"<option value='content'{' selected' if values.get('watch_mode') == 'content' else ''}>GET complete content digest (64 KiB max)</option>"
        + "</select><small>GET reads only the exact configured URL. Goblin stores a digest, never the body.</small></div>"
    )
    model = (
        f"<div class='wizard-field'><label for='model_provider'>Model lane</label><select id='model_provider' name='model_provider'>{options}</select>"
        "<small>Use a local Ollama model, a hosted adapter, or an MCP client. A model proposal never grants target execution.</small></div>"
        + field("model_base_url", "Model endpoint URL", "For Ollama or hosted mode only; hosted endpoints require HTTPS.")
        + "<div class='wizard-fields two'>"
        + field("model_name", "Model name", "For Ollama or hosted mode only.")
        + field("api_key_env", "Hosted API key environment variable", "Variable name only; never enter the key value.")
        + "</div>"
    )
    review = (
        "<p>Review the exact targets and limits above before saving. Goblin rechecks this scope at each request boundary.</p>"
        "<label class='permission'><input type='checkbox' name='permission' value='yes' required>"
        "I have permission to test these targets.</label>"
        "<div class='wizard-submit'><button type='submit'>Save setup &rarr;</button></div>"
    )
    return (
        "<div class='wizard-intro'><span class='section-index'>FIRST RUN / OPERATOR AUTHORITY</span>"
        "<h2>Give Goblin a boundary. Then let it hunt.</h2>"
        "<p>Choose your exact targets, a request budget, and the model lane. "
        "Setup stays local and every revision is saved for review.</p></div>"
        "<div class='wizard-map' aria-label='Setup steps'>"
        "<span><b>01</b> Scope</span><span><b>02</b> Limits</span>"
        "<span><b>03</b> Model</span><span><b>04</b> Confirm</span></div>"
        f"{message}<form class='setup-form' method='post' action='/setup'>"
        + section("01", "Scope", "Exact roots and exclusions define where a watch may go.", scope)
        + section("02", "Limits", "Every cycle stays inside its saved request cap.", boundaries)
        + section("03", "Model", "Bring a local model or a compatible hosted client.", model)
        + section("04", "Confirm", "No action runs before owner confirmation.", review)
        + "</form>"
    )


def build_panel_app(
    state_root: Path | str, *, external_origin: str | None = None,
    model_transport: httpx.BaseTransport | None = None,
) -> Starlette:
    """Build loopback-bound owner setup and review with optional exact HTTPS proxy origin."""
    external_host_list, external_origin_list = _external_transport_allowlist(external_origin, label="panel")
    external_hosts = frozenset(external_host_list)
    external_origins = frozenset(external_origin_list)
    root = Path(state_root)
    auth = PanelAuthStore(root / "panel-auth")
    setup = PublicSetupStore(root)
    candidates = CandidateStore(root / "candidates")
    experiments = PublicExperimentStore(root)
    reports = PublicFindingReport(root)
    terminal = PublicOperatorTerminal(root, transport=model_transport)
    mcp_key = McpCredentialStore(root / "auth")
    hunt_launch_lock = Lock()
    port_text = os.environ.get("GOBLIN_PUBLIC_MCP_PORT", "8766")
    if not port_text.isdecimal() or not 1 <= int(port_text) <= 65535:
        raise ValueError("GOBLIN_PUBLIC_MCP_PORT must be a valid port")
    local_mcp_url = f"http://127.0.0.1:{port_text}/mcp"
    _, mcp_origins = _external_transport_allowlist(
        os.environ.get("GOBLIN_PUBLIC_MCP_ORIGIN") or None,
    )
    mcp_url = f"{mcp_origins[0]}/mcp" if mcp_origins else local_mcp_url
    mcp_location = "External HTTPS MCP endpoint" if mcp_origins else "Local MCP endpoint"
    mcp_access_note = (
        "<p>MCP remains reachable only from the same host until its separate HTTPS origin is configured.</p>"
        if external_hosts and not mcp_origins else ""
    )

    def authorized(request: Request) -> bool:
        return auth.verify_session(request.cookies.get(_COOKIE))

    async def health(request: Request) -> JSONResponse:
        del request
        return JSONResponse({"status": "ok", "panel": "local"}, headers=_HEADERS)

    async def login(request: Request) -> Response:
        if request.method == "GET":
            if authorized(request):
                return RedirectResponse("/", status_code=303)
            message = (
                "Run goblin-public panel-password in a terminal to create the owner password."
                if not auth.is_configured() else "Sign in with the separate operator password."
            )
            return _html(
                f"<main class='login card'><div class='brand'>GOBLIN</div><h1>Operator sign in</h1>"
                f"<p>{escape(message)}</p><form method='post' action='/login'>"
                f"<label for='password'>Operator password</label>"
                f"<input id='password' name='password' type='password' autocomplete='current-password' required>"
                f"<button type='submit'>Unlock console</button></form></main>"
            )
        if not _origin_ok(request, external_hosts=external_hosts, external_origins=external_origins):
            return _html("<main class='login'><h1>Request denied</h1></main>", status=403)
        values = await _form(request)
        password = values.get("password") if values else None
        if not isinstance(password, str) or not auth.verify_password(password):
            return _html("<main class='login'><h1>Sign in failed</h1><p>Check the operator password.</p></main>", status=401)
        response = RedirectResponse("/", status_code=303, headers=_HEADERS)
        response.set_cookie(
            _COOKIE, auth.issue_session(), max_age=_SESSION_SECONDS,
            httponly=True, secure=request.headers.get("host", "").lower() in external_hosts,
            samesite="strict", path="/",
        )
        return response

    async def logout(request: Request) -> Response:
        if not _origin_ok(request, external_hosts=external_hosts, external_origins=external_origins):
            return _html("<main><h1>Request denied</h1></main>", status=403)
        response = RedirectResponse("/login", status_code=303, headers=_HEADERS)
        response.delete_cookie(_COOKIE, path="/")
        return response

    async def setup_route(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        if request.method == "GET":
            return _layout("Setup", _setup_form(_setup_values(setup.load())), active="/setup")
        if not _origin_ok(request, external_hosts=external_hosts, external_origins=external_origins):
            return _html("<main><h1>Request denied</h1></main>", status=403)
        values = await _form(request, max_bytes=32768)
        if values is None:
            return _html("<main><h1>Invalid setup form</h1></main>", status=400)
        try:
            if values.get("permission") != "yes" and values.get("authorize") != "AUTHORIZE":
                raise ValueError("Confirm that you have permission to test these targets")
            source = _setup_source(values)
            validate_setup(source)
            if mcp_key.is_configured() and not mcp_key.token_path.is_file():
                raise ValueError("Active MCP key file is missing; rotate it from the terminal")
            record = setup.save(source, confirmed_authorized=True)
            key = None if mcp_key.is_configured() else mcp_key.rotate()
        except (OSError, ValueError) as exc:
            return _layout("Setup", _setup_form(values, error=str(exc)), active="/setup", status=400)
        connection = (
            f"<p>New MCP key, shown only on this page: <code>{escape(key)}</code></p>"
            "<p>Copy it into your MCP host and close this page. The key is stored in owner-only state.</p>"
            if key else "<p>The existing MCP key was preserved. Its owner-only file can be read from the terminal.</p>"
        )
        return _layout(
            "Setup saved",
            f"<section class='card'><p>Revision <code>{escape(record['fingerprint'][:12])}</code> is active.</p>"
            f"<p>{mcp_location}: <code>{mcp_url}</code></p>{mcp_access_note}{connection}"
            "<p>Target watching remains bounded by the saved scope, cadence, and request budget. "
            "A status change is a review lead, not vulnerability proof.</p></section>"
            "<p><a href='/system'>Review system state</a></p>",
            active="/setup",
        )

    async def operations(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        record = setup.load()
        latest = candidates.latest_watch_cycle()
        tool_runs = candidates.list_tool_runs(limit=20)
        recent = candidates.list_candidates(limit=10)
        config = record["configuration"] if record else None
        cards = [
            ("Setup", "Confirmed" if config else "Required"),
            ("Targets", str(len(config["target_urls"]) if config else 0)),
            ("Review leads", str(len(recent)) + (" recent" if recent else "")),
            ("Latest watch", str(latest["status"]) if latest else "None"),
        ]
        tiles = "".join(
            f"<section class='card metric-card'><div class='muted'>{escape(label)}</div><div class='metric'>{escape(value)}</div></section>"
            for label, value in cards
        )
        cycle = (
            f"<p>Cycle {escape(str(latest['cycle_id']))} · {escape(str(latest['status']))}"
            f" · {escape(str(latest.get('error_type') or 'no error'))}</p>"
            if latest else "<p>No watch cycle has been recorded.</p>"
        )
        response = _layout(
            "Operations",
            "<p class='lede'>Monitor your targets, follow every saved checkpoint, and turn change signals into reviewable leads. "
            "<a href='/setup'>Configure targets →</a> · "
            "<a href='/terminal'>Open terminal →</a> · "
            "<a href='/audit'>Inspect run audit →</a></p>"
            f"<div class='grid metrics-grid'>{tiles}</div>"
            f"{_hunt_control(config, pending=hunt_launch_lock.locked(), notice=request.query_params.get('hunt'))}"
            f"{_progress_scene(config, latest, fingerprint=record['fingerprint'] if record else None, runs=tool_runs)}"
            f"<section class='card'><h2>Latest watch cycle</h2>{cycle}</section>",
            active="/",
        )
        response.headers["Refresh"] = "15"
        return response

    async def hunt_now(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        if not _origin_ok(request, external_hosts=external_hosts, external_origins=external_origins):
            return _html("<main><h1>Request denied</h1></main>", status=403)
        if setup.load() is None:
            return RedirectResponse("/setup", status_code=303)
        if not hunt_launch_lock.acquire(blocking=False):
            return RedirectResponse("/?hunt=busy", status_code=303, headers=_HEADERS)
        try:
            runner = PublicWatchRunner(root)
        except (OSError, ValueError):
            hunt_launch_lock.release()
            return _layout(
                "Hunt unavailable",
                "<p class='danger'>Watch state could not be opened. Review the local service log.</p>",
                active="/", status=409,
            )

        def launch() -> None:
            try:
                runner.run_once(owner_initiated=True)
            except Exception:
                _LOGGER.exception("Manual watch cycle failed")
            finally:
                hunt_launch_lock.release()

        return RedirectResponse(
            "/?hunt=started", status_code=303, headers=_HEADERS,
            background=BackgroundTask(launch),
        )

    async def targets(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        record = setup.load()
        if record is None:
            return _layout(
                "Targets",
                "<p>No targets have been supplied. <a href='/setup'>Complete setup</a> before watching.</p>",
                active="/targets",
            )
        config = record["configuration"]
        roots = "".join(
            f"<div class='row'><code>{escape(str(url))}</code></div>"
            for url in config["target_urls"]
        )
        note = config.get("authorization_reference")
        note_html = f"<p>Owner note: {escape(str(note))}</p>" if note else ""
        exclusions = "".join(
            f"<div class='row'><code>{escape(str(url))}</code></div>"
            for url in config["excluded_urls"]
        )
        return _layout(
            "Targets",
            "<p>These targets and exclusions come from your saved setup. "
            "Goblin has no curated program list and this page makes no target request.</p>"
            f"<div class='grid'><section class='card'><h2>Targets</h2>{roots}</section>"
            f"<section class='card'><h2>Exclusions</h2>{exclusions or '<p>None configured.</p>'}</section></div>"
            f"<section class='card'><h2>Input and limits</h2>"
            f"<p>These owner-supplied targets define the watch boundary.</p>{note_html}"
            f"<p>Watch every {config['interval_seconds']} seconds, at most "
            f"{config['max_requests_per_cycle']} request(s) per cycle.</p>"
            "<p><a href='/setup'>Review or revise setup</a></p></section>",
            active="/targets",
        )

    async def investigations(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        records = candidates.list_candidates(limit=50)
        items = "".join(
            f"<div class='row'><div><a href='/investigations/{escape(str(row['candidate_id']), quote=True)}'>"
            f"{escape(str(row['title']))}</a>"
            f"<div class='muted'>{len(row.get('artifact_lineage') or [])} artifact(s) · "
            f"{len(row.get('validation_rounds') or [])} validation round(s) · "
            f"{escape(str(row.get('next_action') or 'Review evidence'))}</div></div>"
            f"<span class='badge'>{escape(str(row['candidate_state']['state']))}</span></div>"
            for row in records
        )
        return _layout(
            "Investigations",
            "<p>Replayable candidate timelines. Browser and Burp proof appear only after bounded "
            "executed evidence is attached.</p>"
            f"<section class='card'>{items or '<p>No investigations yet.</p>'}</section>",
            active="/investigations",
        )

    async def investigation_detail(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        candidate_id = request.path_params["candidate_id"]
        try:
            row = candidates.get_candidate(candidate_id)
        except (KeyError, ValueError):
            return _html("<main><h1>Investigation not found</h1></main>", status=404)
        try:
            candidates.verify_candidate(candidate_id)
        except ValueError:
            return _layout(
                "Investigation integrity warning",
                "<p class='danger'>Saved events or artifact digests did not match. Review the ledger from a trusted backup.</p>",
                active="/investigations", status=409,
            )
        events = "".join(
            f"<div class='row'><div><strong>{escape(str(item.get('event') or 'event').replace('_', ' ').title())}</strong>"
            f"<div class='muted'>{escape(str(item.get('timestamp') or ''))}</div></div>"
            f"<span class='badge'>{escape(str(item.get('state') or 'recorded'))}</span></div>"
            for item in (row.get("runtime_events") or [])[-30:]
        )
        artifacts = "".join(
            f"<div class='row'><div><strong>{escape(str(item.get('kind') or 'artifact'))}</strong>"
            f"<div class='muted'>{escape(str(item.get('artifact_id') or ''))} · "
            f"SHA-256 {escape(str(item.get('sha256') or '')[:12])}</div></div></div>"
            for item in (row.get("artifact_lineage") or [])[-30:]
        )
        proof = row.get("proof_state") or {}
        return _layout(
            str(row["title"]),
            "<p><a href='/investigations'>← Back to investigations</a></p>"
            f"<p>Proof stage: <strong>{escape(str(proof.get('proof_stage') or 'unknown'))}</strong> · "
            f"Next action: {escape(str(row.get('next_action') or 'Review evidence'))}</p>"
            f"<div class='grid'><section class='card'><h2>Event timeline</h2>{events}</section>"
            f"<section class='card'><h2>Artifact lineage</h2>{artifacts or '<p>No artifacts attached.</p>'}</section></div>"
            f"<p><a href='/candidates/{escape(candidate_id, quote=True)}'>Review evidence and add a note</a></p>",
            active="/investigations",
        )

    async def candidate_list(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        records = candidates.list_candidates(limit=50)
        items = "".join(
            f"<div class='row'><div><a href='/candidates/{escape(str(row['candidate_id']), quote=True)}'>"
            f"{escape(str(row['title']))}</a><div class='muted'>{escape(str(row.get('next_action') or 'Review evidence'))}</div></div>"
            f"<span class='badge'>{escape(str(row['candidate_state']['state']))}</span></div>"
            for row in records
        )
        return _layout(
            "Candidates",
            f"<p>{len(records)} saved review lead(s). No status alone establishes proof.</p>"
            f"<section class='card'>{items or '<p>No candidates yet.</p>'}</section>",
            active="/candidates",
        )

    async def candidate_detail(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        candidate_id = request.path_params["candidate_id"]
        try:
            row = candidates.get_candidate(candidate_id)
        except (KeyError, ValueError):
            return _html("<main><h1>Candidate not found</h1></main>", status=404)
        try:
            verified = candidates.verify_candidate(candidate_id)
        except ValueError:
            return _layout(
                "Candidate integrity warning",
                "<p class='danger'>Saved events or artifact digests did not match the candidate record. Review the ledger from a trusted backup.</p>",
                active="/candidates", status=409,
            )
        if request.method == "POST":
            if not _origin_ok(request, external_hosts=external_hosts, external_origins=external_origins):
                return _html("<main><h1>Request denied</h1></main>", status=403)
            values = await _form(request, max_bytes=4096)
            if values is None:
                return _html("<main><h1>Invalid review form</h1></main>", status=400)
            try:
                if values.get("review_decision"):
                    candidates.record_review_outcome(
                        candidate_id, decision=values["review_decision"],
                        note=values.get("note", ""),
                    )
                else:
                    candidates.add_review_note(candidate_id, values.get("note", ""))
            except ValueError as exc:
                return _layout(
                    "Review note not saved",
                    f"<p class='danger'>{escape(str(exc))}</p>",
                    active="/candidates", status=400,
                )
            return RedirectResponse(f"/candidates/{candidate_id}", status_code=303, headers=_HEADERS)
        proposal_rows = experiments.list(candidate_id=candidate_id, limit=16)
        proposal_items = "".join(
            f"<div class='row'><div><strong>{escape(str(item['plan']['experiment']['agent']))}</strong>"
            f"<div class='muted'>{escape(str(item['plan']['experiment']['hypothesis']))}</div>"
            f"<small>{escape(item['experiment_id'])} · "
            f"{escape(str(item['plan']['execution_mode']))} · "
            f"{escape(str(item['plan']['experiment']['max_requests']))} request(s)</small></div>"
            f"<div><span class='badge'>{escape(item['status'])}"
            f"{' · ' + escape(item['attempt']['status']) if item.get('attempt') else ''}</span>"
            f"<div><a href='/experiments/{quote(item['experiment_id'])}'>Review plan →</a></div>"
            "</div></div>"
            for item in proposal_rows
        )
        proof = row.get("proof_state") or {}
        current_setup = setup.load()
        suggested = (
            public_model_agent_options(current_setup["configuration"], row)[:6]
            if current_setup and (row.get("source_trigger") or {}).get("setup_fingerprint") == current_setup["fingerprint"]
            else []
        )
        suggestion_rows = "".join(
            f"<div class='row'><div><strong>{escape(str(item['name']))}</strong>"
            f"<p>{escape(str(item['reason']))}</p>"
            f"<small>{escape(str(item['suggested_targets'][0]))} · "
            f"up to {item['max_requests']} request(s)</small></div>"
            f"<span class='badge'>{escape(str(item['phase']))}</span></div>"
            for item in suggested
        )
        recent_outcome = (row.get("review_outcomes") or [None])[-1]
        report_link = ""
        if recent_outcome and recent_outcome["decision"] == "VALID":
            try:
                reports.render(candidate_id)
            except (KeyError, ValueError):
                pass
            else:
                report_link = (
                    f"<p><a href='/candidates/{quote(candidate_id)}/report.md'>"
                    "Download full finding report ↗</a></p>"
                )
        fields = (
            ("State", row["candidate_state"]["state"]),
            ("Owner outcome", recent_outcome["decision"] if recent_outcome else "Pending"),
            ("Initial proof gap", proof.get("proof_stage") or "Unknown"),
            ("Latest validation", (row.get("validation_rounds") or [{}])[-1].get("state") or "Pending"),
            ("Next action", row.get("next_action") or "Review evidence"),
            ("Source", (row.get("source_trigger") or {}).get("source") or "Recorded observation"),
            ("Artifacts", str(verified["artifact_count"])),
            ("Validation rounds", str(verified["validation_round_count"])),
            ("Replay events", str(verified["event_count"])),
        )
        details = "".join(
            f"<div class='row'><span class='muted'>{escape(label)}</span><strong>{escape(str(value))}</strong></div>"
            for label, value in fields
        )
        gaps = "".join(
            f"<li>{escape(str(item))}</li>" for item in (proof.get("missing_primitives") or [])
        )
        artifacts = "".join(
            f"<div class='row'><div><strong>{escape(str(item.get('kind') or 'artifact'))}</strong>"
            f"<div class='muted'>{escape(str(item.get('artifact_id') or ''))} · "
            f"{escape(str(item.get('size_bytes') or 0))} bytes</div></div></div>"
            for item in (row.get("artifact_lineage") or [])[-10:]
        )
        notes = "".join(
            f"<div class='row'><div><p>{escape(str(item.get('note') or ''))}</p>"
            f"<div class='muted'>{escape(str(item.get('recorded_at') or ''))}</div></div></div>"
            for item in reversed((row.get("review_notes") or [])[-10:])
        )
        outcomes = "".join(
            f"<div class='row'><div><strong>{escape(str(item.get('decision') or ''))}</strong>"
            f"<p>{escape(str(item.get('note') or ''))}</p>"
            f"<div class='muted'>Round {escape(str(item.get('basis_round') or 0))} · "
            f"{escape(str(item.get('recorded_at') or ''))}</div></div></div>"
            for item in reversed((row.get("review_outcomes") or [])[-10:])
        )
        structure = (row.get("source_trigger") or {}).get("semantic_diff")
        structure_card = ""
        if isinstance(structure, dict) and structure.get("format") == "json_structure":
            added_paths = structure.get("added")
            removed_paths = structure.get("removed")
            added = "".join(
                f"<li><code>{escape(str(path))}</code></li>"
                for path in (added_paths[:16] if isinstance(added_paths, list) else [])
            )
            removed = "".join(
                f"<li><code>{escape(str(path))}</code></li>"
                for path in (removed_paths[:16] if isinstance(removed_paths, list) else [])
            )
            interpretation = (
                "Content digest changed; bounded JSON paths and types stayed the same."
                if structure.get("paths_unchanged") else
                "Only JSON paths and types are shown; response values were not saved."
            )
            structure_card = (
                "<section class='card'><h2>JSON structure change</h2>"
                f"<p>{escape(interpretation)}</p>"
                f"<p>Added {escape(str(structure.get('added_count', 0)))}; "
                f"removed {escape(str(structure.get('removed_count', 0)))}.</p>"
                f"<div class='grid'><div><h3>Added paths</h3><ul>{added or '<li>None</li>'}</ul></div>"
                f"<div><h3>Removed paths</h3><ul>{removed or '<li>None</li>'}</ul></div></div></section>"
            )
        return _layout(
            str(row["title"]),
            f"<p><a href='/candidates'>← Back to candidates</a></p>"
            f"<div class='grid'><section class='card'><h2>Review state</h2>{details}</section>"
            f"<section class='card'><h2>Missing proof</h2><ul>{gaps}</ul>"
            "<p>A review note records judgment; it does not establish vulnerability proof.</p></section></div>"
            f"<section class='card'><h2>Model-ready next lanes</h2>"
            "<p>These lanes fit the saved target, evidence, and request budget. "
            "The model proposes one hypothesis; the owner reviews and dispatches it.</p>"
            f"{suggestion_rows or '<p>Review the saved evidence or target setup before another tool step.</p>'}"
            f"<p><a href='/terminal?candidate={quote(candidate_id)}'>Ask for the next hypothesis →</a></p></section>"
            f"<section class='card'><h2>Experiment plans</h2>"
            "<p>MCP can propose and run an available adapter after the local owner approves the exact plan with an explicit model execution grant.</p>"
            f"{proposal_items or '<p>No proposals saved.</p>'}</section>"
            f"<section class='card'><h2>Artifact lineage</h2>{artifacts or '<p>No artifacts attached.</p>'}"
            f"{report_link}</section>"
            f"{structure_card}"
            f"<section class='card'><h2>Operator memory</h2>"
            f"{outcomes or '<p>No owner outcome yet.</p>'}"
            "<p>Outcomes are owner classifications, not vulnerability proof.</p>"
            f"<form class='setup-form' method='post' action='/candidates/{candidate_id}'>"
            "<div><label for='review-decision'>Review outcome</label>"
            "<select id='review-decision' name='review_decision' required>"
            "<option value=''>Select an outcome</option>"
            "<option value='VALID'>Valid</option><option value='DEAD'>Dead</option>"
            "<option value='INTERESTING_LATER'>Interesting later</option>"
            "<option value='NEEDS_PROOF'>Needs proof</option></select></div>"
            "<div><label for='outcome-note'>Why?</label>"
            "<textarea id='outcome-note' name='note' maxlength='500' required></textarea></div>"
            "<button type='submit'>Save outcome</button></form>"
            f"<h3>Review notes</h3>{notes or '<p>No review notes yet.</p>'}"
            f"<form class='setup-form' method='post' action='/candidates/{candidate_id}'>"
            "<div><label for='note'>Add review note</label>"
            "<textarea id='note' name='note' maxlength='2000' required></textarea>"
            "<small>Record what changed, what evidence is missing, or why this lead was set aside.</small></div>"
            "<button type='submit'>Save review note</button></form></section>",
            active="/candidates",
        )

    def terminal_page(
        *, selected: str = "", selected_experiment: str = "",
        error: str | None = None, question: str = "",
    ) -> HTMLResponse:
        record = setup.load()
        model = record["configuration"]["model"] if record else {"provider": "unconfigured"}
        model_name = model.get("model_name") or model["provider"]
        recent = candidates.list_candidates(limit=50)
        choices = "".join(
            f"<option value='{escape(str(item['candidate_id']), quote=True)}'"
            f"{' selected' if item['candidate_id'] == selected else ''}>"
            f"{escape(str(item['title'])[:90])}</option>"
            for item in recent
        )
        entries = list(reversed(terminal.history(limit=24, all_contexts=True)))
        transcript = "".join(
            "<div class='terminal-exchange'>"
            f"<div class='terminal-prompt'>owner@{escape(str(item['candidate_id'] or 'runtime'))}"
            f" · {escape(str(item['recorded_at']))}</div>"
            f"<div class='terminal-question'>{escape(str(item['question']))}</div>"
            f"<div class='terminal-prompt'>goblin@{escape(str(item['model_name']))}</div>"
            f"<pre class='terminal-answer'>{escape(str(item['answer']))}</pre></div>"
            for item in entries
        ) or (
            "<div class='terminal-prompt'>goblin@runtime</div>"
            "<pre class='terminal-answer'>No model exchange is recorded yet. "
            "Select a saved candidate to attach its compact evidence, or ask about the latest watch. "
            "The local model can call one approved experiment through MCP after owner review.</pre>"
        )
        all_plans = experiments.list(limit=50)
        plans = all_plans[:8]
        approved_choices = "".join(
            f"<option value='{escape(str(item['experiment_id']), quote=True)}'"
            f"{' selected' if item['experiment_id'] == selected_experiment else ''}>"
            f"{escape(str(item['plan']['experiment']['agent']))} · "
            f"{escape(str(item['candidate_id']))} · "
            f"{escape(str(item['experiment_id'])[-8:])}</option>"
            for item in all_plans
            if item['status'] == 'APPROVED' and item['model_execution_allowed']
            and item.get('attempt') is None
        )
        plan_rows = "".join(
            f"<div class='row'><div><a href='/candidates/{quote(str(item['candidate_id']))}'>"
            f"{escape(str(item['plan']['experiment']['agent']))}</a>"
            f"<div class='muted'>{escape(str(item['plan']['experiment']['hypothesis']))}</div>"
            f"<div class='audit-meta'>{escape(str(item['experiment_id']))}</div></div>"
            f"<div><span class='badge'>{escape(str(item['status']))}</span>"
            f"<div><a href='/experiments/{quote(item['experiment_id'])}'>Review plan →</a></div>"
            "</div></div>"
            for item in plans
        )
        warning = f"<p class='danger' role='alert'>{escape(error)}</p>" if error else ""
        model_note = (
            "Choose a local or hosted model in <a href='/setup'>Setup</a> to converse here. "
            "MCP clients can still use Goblin's separate endpoint."
            if model["provider"] in {"external_mcp", "unconfigured"}
            else f"Configured reasoning: <strong>{escape(str(model_name))}</strong> via "
                 f"{escape(str(model['provider']))}. Responses and hypotheses use saved, bounded context."
        )
        return _layout(
            "Operator terminal",
            "<p class='lede'>Ask Goblin about saved work and request the next bounded hypothesis. "
            "The model reads compact evidence and prior experiment outcomes. "
            "After you approve an exact plan, it can call that plan through MCP.</p>"
            f"<section class='card'><p>{model_note}</p>{warning}"
            "<div class='terminal-surface'><div class='terminal-bar'>"
            "<span class='terminal-dot'></span><span class='terminal-dot'></span>"
            "<span class='terminal-dot'></span><strong>goblin@runtime / model session</strong>"
            "</div><div id='terminal-screen' class='terminal-screen' role='log' "
            "aria-label='Model transcript' aria-live='off'>"
            f"{transcript}</div>"
            "<form class='setup-form terminal-compose' method='post' action='/terminal'>"
            "<div><label for='terminal-candidate'>Candidate context</label>"
            f"<select id='terminal-candidate' name='candidate_id'><option value=''>"
            f"Runtime overview</option>{choices}</select>"
            "<small>Choose one saved candidate for proof gaps and experiment history.</small></div>"
            "<div><label for='terminal-question'>Ask Goblin</label>"
            f"<textarea id='terminal-question' name='question' maxlength='1000'"
            f" placeholder='What changed in the last watch?'>{escape(question)}</textarea></div>"
            "<div><label for='terminal-experiment'>Owner-approved MCP step</label>"
            f"<select id='terminal-experiment' name='experiment_id'><option value=''>"
            f"Select an approved plan</option>{approved_choices}</select>"
            "<small>The model may call only this exact plan. Its result appears in Run audit.</small></div>"
            "<div class='terminal-actions'><button type='submit' name='mode' value='ask'>"
            "Ask model</button><button type='submit' name='mode' value='suggest'>"
            "Suggest next hypothesis</button><button type='submit' name='mode' value='execute'"
            f"{' disabled' if not approved_choices else ''}>Continue approved step</button>"
            "</div></form></div></section>"
            "<details class='card terminal-plan-drawer'><summary>Saved plans and review</summary>"
            f"{plan_rows or '<p>No model or MCP experiment proposal has been saved.</p>'}"
            "</details><script src='/terminal.js' defer></script>",
            active="/terminal", status=400 if error else 200,
        )

    async def terminal_route(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        selected = request.query_params.get("candidate", "")
        if request.method == "GET":
            return terminal_page(
                selected=selected,
                selected_experiment=request.query_params.get("experiment", ""),
            )
        if not _origin_ok(request, external_hosts=external_hosts, external_origins=external_origins):
            return _html("<main><h1>Request denied</h1></main>", status=403)
        values = await _form(request, max_bytes=4096)
        if values is None:
            return terminal_page(error="Invalid terminal form")
        selected = values.get("candidate_id", "")
        question = values.get("question", "")
        try:
            if values.get("mode") == "ask":
                await run_in_threadpool(terminal.ask, question, candidate_id=selected or None)
            elif values.get("mode") == "suggest":
                if not selected:
                    raise ValueError("Select a saved candidate before requesting a hypothesis")
                await run_in_threadpool(PublicModelPlanner(root, transport=model_transport).suggest, selected)
            elif values.get("mode") == "execute":
                await run_in_threadpool(
                    terminal.execute_approved_model, selected,
                    values.get("experiment_id", ""), question=question,
                )
            else:
                raise ValueError("Choose Ask model, Suggest next hypothesis, or Continue approved step")
        except (httpx.HTTPError, ModelRouterError):
            return terminal_page(
                selected=selected, question=question,
                error="Configured model request failed or returned an invalid response",
            )
        except (KeyError, OSError, ValueError) as exc:
            return terminal_page(selected=selected, question=question, error=str(exc))
        return RedirectResponse(
            f"/terminal?candidate={quote(selected)}" if selected else "/terminal",
            status_code=303, headers=_HEADERS,
        )

    async def terminal_script(request: Request) -> Response:
        if not authorized(request):
            return Response(status_code=403, headers=_HEADERS)
        return Response(
            "(()=>{const log=document.getElementById('terminal-screen');"
            "if(log)log.scrollTop=log.scrollHeight})()",
            media_type="application/javascript", headers=_HEADERS,
        )

    async def experiment_detail(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        experiment_id = request.path_params["experiment_id"]
        try:
            item = experiments.get(experiment_id)
            candidates.verify_candidate(item["candidate_id"])
        except (KeyError, ValueError):
            return _html("<main><h1>Experiment not found</h1></main>", status=404)
        if request.method == "POST":
            if not _origin_ok(
                request, external_hosts=external_hosts, external_origins=external_origins,
            ):
                return _html("<main><h1>Request denied</h1></main>", status=403)
            values = await _form(request, max_bytes=2048)
            allowed = {
                "decision", "confirm_owner_review", "allow_model_execution",
                "allow_archive_query", "allow_provider_query",
            }
            if (
                values is None or set(values) - allowed
                or any(values.get(key) not in {None, "yes"} for key in allowed - {"decision"})
                or values.get("confirm_owner_review") != "yes"
            ):
                return _layout(
                    "Invalid experiment review",
                    "<p class='danger'>Review the exact plan and confirm your decision.</p>",
                    active="/audit", status=400,
                )
            try:
                experiments.review(
                    experiment_id, decision=values.get("decision", ""),
                    confirmed_owner=True,
                    allow_model_execution=values.get("allow_model_execution") == "yes",
                    allow_archive_query=values.get("allow_archive_query") == "yes",
                    allow_provider_query=values.get("allow_provider_query") == "yes",
                )
            except ValueError as exc:
                return _layout(
                    "Experiment review not saved",
                    f"<p class='danger'>{escape(str(exc))}</p>"
                    f"<p><a href='/experiments/{quote(experiment_id)}'>Back to plan</a></p>",
                    active="/audit", status=400,
                )
            return RedirectResponse(
                f"/experiments/{quote(experiment_id)}", status_code=303, headers=_HEADERS,
            )
        plan = item["plan"]["experiment"]
        agent = plan["agent"]
        targets = "".join(
            f"<li><code>{escape(str(target))}</code></li>" for target in plan["targets"]
        )
        detail = (
            f"<p><strong>Query parameter:</strong> <code>{escape(str(plan['parameter']))}</code></p>"
            if plan.get("parameter") else
            f"<p><strong>CVE ID sent to provider:</strong> <code>{escape(str(plan['cve_id']))}</code></p>"
            if plan.get("cve_id") else ""
        )
        provider = (
            "<label><input type='checkbox' name='allow_archive_query' value='yes'> "
            "Allow a third-party archive query for this domain</label>"
            if agent in {"gau", "waybackurls"} else
            "<label><input type='checkbox' name='allow_provider_query' value='yes'> "
            "Allow this bounded external provider query</label>"
            if agent in {"subfinder", "dnsx", "interactsh", "vulnx"} else ""
        )
        form = (
            f"<form class='setup-form' method='post' action='/experiments/{quote(experiment_id)}'>"
            "<label><input type='checkbox' name='allow_model_execution' value='yes'> "
            "Let the model execute this exact plan once through MCP</label>"
            f"{provider}"
            "<label><input type='checkbox' name='confirm_owner_review' value='yes' required> "
            "I reviewed the target, tool, and budgets</label>"
            "<div class='terminal-actions'>"
            "<button type='submit' name='decision' value='approve'>Approve plan</button>"
            "<button type='submit' name='decision' value='reject'>Reject plan</button>"
            "</div></form>"
            if item["status"] == "PROPOSED" else ""
        )
        approval = (
            "<p>MCP execution granted for this plan. The model can call "
            "<code>goblin_execute_experiment</code> with the experiment ID. "
            f"<a href='/terminal?candidate={quote(item['candidate_id'])}"
            f"&amp;experiment={quote(experiment_id)}'>Continue in operator terminal →</a></p>"
            if item["model_execution_allowed"] and item["status"] == "APPROVED"
            else "<p>MCP execution was not granted. The owner CLI can run an approved plan.</p>"
            if item["status"] == "APPROVED" else ""
        )
        attempt = item.get("attempt")
        attempt_text = (
            f"<p>Attempt {escape(str(attempt['attempt_number']))}: "
            f"{escape(str(attempt['status']))} via {escape(str(attempt['initiator']))}"
            f" · run {escape(str(attempt.get('result_run_id') or 'none'))}</p>"
            if attempt else "<p>No execution attempt recorded.</p>"
        )
        return _layout(
            "Experiment review",
            f"<p><a href='/candidates/{quote(item['candidate_id'])}'>← Candidate</a></p>"
            f"<section class='card'><h2>{escape(str(agent))} · {escape(str(item['status']))}</h2>"
            f"<p><strong>Hypothesis:</strong> {escape(str(plan['hypothesis']))}</p>"
            f"<p><strong>Expected artifact:</strong> {escape(str(plan['expected_artifact']))}</p>"
            f"{detail}<p><strong>Scope:</strong></p><ul>{targets}</ul>"
            f"<p><strong>Budget:</strong> {escape(str(plan['max_requests']))} request(s) "
            f"or queries in {escape(str(plan['budget_seconds']))} seconds.</p>"
            f"<p><strong>Expand when:</strong> {escape(str(plan['expand_when']))}</p>"
            f"<p><strong>Stop when:</strong> {escape(str(plan['stop_when']))}</p>"
            f"<p><strong>Experiment ID:</strong> <code>{escape(experiment_id)}</code></p>"
            f"{form}{approval}{attempt_text}</section>",
            active="/audit",
        )

    async def run_audit(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        watches = candidates.list_watch_cycles(limit=20)
        runs = candidates.list_tool_runs(limit=50)
        plans = experiments.list(limit=50)
        leads = candidates.list_candidates(limit=50)
        burp_runs = [item for item in runs if item["tool"] == "burp"]
        def timestamp(value: object) -> str:
            try:
                return datetime.fromtimestamp(float(value), UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
            except (TypeError, ValueError, OverflowError):
                return "Unknown time"
        def tool_work(item: dict) -> str:
            summary = item.get("summary") or {}
            if type(summary.get("request_count")) is int:
                return f"{summary['request_count']} request(s)"
            if type(summary.get("routes_checked")) is int:
                return f"{summary['routes_checked']} route(s) checked"
            if isinstance(summary.get("ports_checked"), list):
                return f"{len(summary['ports_checked'])} port(s) checked"
            if type(summary.get("query_count")) is int:
                return f"{summary['query_count']} provider query(s)"
            if type(summary.get("route_count")) is int:
                return f"{summary['route_count']} saved route(s)"
            return "work count not recorded"
        def audit_empty(message: str) -> str:
            return f'<p class="audit-empty">{escape(message)}</p>'
        watch_rows = "".join(
            f"<div class='row'><div><strong>Watch {escape(str(item['cycle_id']))}</strong>"
            f"<div class='audit-meta'>{'Owner launch · ' if (item.get('summary') or {}).get('trigger') == 'owner_button' else ''}"
            f"{escape(timestamp(item['started_unix']))} · "
            f"{escape(str((item['summary'] or {}).get('requests', 0)))} request(s) · "
            f"{escape(str((item['summary'] or {}).get('unknown_status', 0)))} unknown status · "
            f"{escape(str(item.get('error_type') or 'no process error'))}</div></div>"
            f"<span class='badge'>{escape(str(item['status']))}</span></div>"
            for item in watches
        )
        tool_rows = "".join(
            f"<div class='row'><div><strong>{escape(str(item['tool']))}</strong>"
            f"<div class='audit-meta'>{escape(timestamp(item['started_unix']))} · "
            f"{escape(str(item['target_url']))} · "
            f"{escape(tool_work(item))} · "
            f"{escape(str(item.get('error_type') or 'no process error'))}</div>"
            f"<div class='audit-meta'>Run {escape(str(item['run_id']))}</div></div>"
            f"<span class='badge'>{escape(str(item['status']))}</span></div>"
            for item in runs
        )
        plan_rows = "".join(
            f"<div class='row'><div><a href='/candidates/{quote(str(item['candidate_id']))}'>"
            f"{escape(str(item['plan']['experiment']['agent']))}</a>"
            f"<div class='audit-meta'>{escape(timestamp(item['created_unix']))} · "
            f"{escape(str(item['plan']['experiment']['hypothesis']))}</div>"
            f"<div class='audit-meta'>Experiment {escape(str(item['experiment_id']))} · "
            f"attempt {escape(str((item.get('attempt') or {}).get('status') or 'none'))}</div></div>"
            f"<div><span class='badge'>{escape(str(item['status']))}</span>"
            f"<div><a href='/experiments/{quote(item['experiment_id'])}'>Review plan →</a></div>"
            "</div></div>"
            for item in plans
        )
        lead_rows = "".join(
            f"<div class='row'><div><a href='/candidates/{quote(str(item['candidate_id']))}'>"
            f"{escape(str(item['title']))}</a><div class='audit-meta'>"
            f"{escape(str(item['candidate_id']))} · "
            f"{len(item.get('artifact_lineage') or [])} artifact(s) · "
            f"{len(item.get('validation_rounds') or [])} validation round(s) · "
            f"owner {escape(str(((item.get('review_outcomes') or [None])[-1] or {}).get('decision') or 'unreviewed'))}"
            "</div></div>"
            f"<span class='badge'>{escape(str(item['candidate_state']['state']))}</span></div>"
            for item in leads
        )
        metrics = (
            ("Recent watch cycles", len(watches)),
            ("Recent tool runs", len(runs)),
            ("Recent Burp replays", len(burp_runs)),
            ("Recent hypotheses", len(plans)),
            ("Recent candidates", len(leads)),
            ("Recent owner valid", sum(
                1 for item in leads
                if ((item.get("review_outcomes") or [None])[-1] or {}).get("decision") == "VALID"
            )),
        )
        tiles = "".join(
            f"<section class='card metric-card'><div class='muted'>{escape(label)}</div>"
            f"<div class='metric'>{value}</div></section>" for label, value in metrics
        )
        response = _layout(
            "Run audit",
            "<p class='lede'>Live records from this public instance. Availability in the toolchain "
            "and synthetic CI checks do not count as target executions or findings.</p>"
            f"<div class='grid audit-metrics'>{tiles}</div>"
            f"<section class='card'><h2>Burp Proxy</h2><p>"
            f"{'Last replay: ' + escape(str(burp_runs[0]['status'])) + ' · ' + escape(timestamp(burp_runs[0]['started_unix'])) if burp_runs else 'No Burp replay in recent run history.'}"
            "</p><p class='muted'>Burp is an optional owner-provided proof engine. "
            "It appears here only after a reviewed run is recorded.</p></section>"
            f"<section class='card'><h2>Watch cycles</h2>{watch_rows or audit_empty('No watch cycle recorded.')}</section>"
            f"<section class='card'><h2>Tool executions</h2>{tool_rows or audit_empty('No adapter in recent run history.')}</section>"
            f"<section class='card'><h2>Model and MCP hypotheses</h2>{plan_rows or audit_empty('No hypothesis saved.')}</section>"
            f"<section class='card'><h2>Candidate lineage</h2>{lead_rows or audit_empty('No candidate saved.')}</section>",
            active="/audit",
        )
        response.headers["Refresh"] = "15"
        return response

    async def finding_report(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        candidate_id = request.path_params["candidate_id"]
        try:
            markdown = reports.render(candidate_id)
        except (KeyError, ValueError):
            return _layout(
                "Report unavailable",
                "<p class='danger'>A current owner-valid review and matching saved proof "
                "are required for this report.</p>",
                active="/findings", status=409,
            )
        return Response(
            markdown, media_type="text/markdown",
            headers={
                **_HEADERS,
                "Content-Disposition": f'attachment; filename="goblin-{candidate_id}-report.md"',
            },
        )

    async def findings(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        rows = candidates.list_candidates(limit=100)
        reviewed = [
            row for row in rows
            if ((row.get("review_outcomes") or [None])[-1] or {}).get("decision") == "VALID"
        ]
        items = []
        for row in reviewed:
            candidate_id = str(row["candidate_id"])
            try:
                candidates.verify_candidate(candidate_id)
            except (KeyError, ValueError):
                items.append(
                    f"<div class='row'><strong>{escape(candidate_id)}</strong>"
                    "<span class='badge danger'>Integrity warning</span></div>"
                )
                continue
            outcome = row["review_outcomes"][-1]
            latest_round = (row.get("validation_rounds") or [{}])[-1]
            evidence = ", ".join(
                str(item["kind"]) for item in (row.get("artifact_lineage") or [])[-4:]
            )
            try:
                reports.render(candidate_id)
            except (KeyError, ValueError):
                report_link = "<small>Report needs a saved proof observation.</small>"
            else:
                report_link = (
                    f"<a href='/candidates/{quote(candidate_id)}/report.md'>"
                    "Download full report ↗</a>"
                )
            items.append(
                f"<div class='row'><div><a href='/candidates/{quote(candidate_id)}'>"
                f"{escape(str(row['title']))}</a>"
                f"<div class='audit-meta'>Latest validation {escape(str(latest_round.get('state') or 'pending'))} · "
                f"{len(row.get('artifact_lineage') or [])} artifact(s)</div>"
                f"<p>{escape(str(outcome.get('note') or 'Owner review saved.'))}</p>"
                f"<small>Recent evidence: {escape(evidence or 'none')}</small>"
                f"<div>{report_link}</div></div>"
                "<span class='badge'>Owner valid</span></div>"
            )
        return _layout(
            "Findings",
            "<p class='lede'>Owner-validated leads with saved evidence lineage. "
            "Review the linked artifacts and proof state before reporting.</p>"
            f"<section class='card'>{''.join(items) or '<p>No owner-validated finding has been recorded.</p>'}</section>",
            active="/findings",
        )

    async def system(request: Request) -> Response:
        if not authorized(request):
            return RedirectResponse("/login", status_code=303)
        record = setup.load()
        config = record["configuration"] if record else None
        roots = "".join(f"<div class='row'><code>{escape(url)}</code></div>" for url in config["target_urls"]) if config else "<p>No targets saved.</p>"
        summary = (
            f"<p>Cadence {config['interval_seconds']} seconds · {config['max_requests_per_cycle']} request(s) per cycle "
            f"· model {escape(config['model']['provider'])}</p>"
            if config else "<p>Run the terminal wizard before any target watch.</p>"
        )
        return _layout(
            "System",
            f"<div class='grid'><section class='card'><h2>Scope authority</h2>{summary}{roots}<p><a href='/setup'>Review setup</a></p></section>"
            f"<section class='card'><h2>MCP connection</h2><p>Read, proposal, and owner-granted execution tools · "
            f"{'key configured' if mcp_key.is_configured() else 'key required'}</p>"
            f"<p>{mcp_location}: <code>{mcp_url}</code></p>{mcp_access_note}"
            f"<p>Use a separate Goblin MCP key in your client. The operator password never grants MCP access.</p></section></div>",
            active="/system",
        )

    app = Starlette(routes=[
        Route("/healthz", health),
        Route("/login", login, methods=["GET", "POST"]),
        Route("/logout", logout, methods=["POST"]),
        Route("/", operations),
        Route("/hunt-now", hunt_now, methods=["POST"]),
        Route("/terminal", terminal_route, methods=["GET", "POST"]),
        Route("/terminal.js", terminal_script),
        Route("/audit", run_audit),
        Route("/experiments/{experiment_id}", experiment_detail, methods=["GET", "POST"]),
        Route("/targets", targets),
        Route("/setup", setup_route, methods=["GET", "POST"]),
        Route("/candidates", candidate_list),
        Route("/investigations", investigations),
        Route("/investigations/{candidate_id}", investigation_detail),
        Route("/candidates/{candidate_id}/report.md", finding_report),
        Route("/candidates/{candidate_id}", candidate_detail, methods=["GET", "POST"]),
        Route("/findings", findings),
        Route("/system", system),
    ])
    app.add_middleware(PanelHostMiddleware, external_hosts=external_hosts)
    return app
