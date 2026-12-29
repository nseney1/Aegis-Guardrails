# Aegis licensing FAQ

This page explains the Aegis Source-Available License 1.0 (`LICENSES/LicenseRef-Aegis-Source-Available-1.0.txt`, short
ASAL-1.0) and the contributor terms (`docs/CONTRIBUTOR-TERMS.md`). Where they differ from this page, the licence and the
terms govern (ASAL-1.0 B.17). This page is not legal advice.

## 1. In one minute

**Who this applies to.** The rules below apply to anyone who uses, copies, modifies or shares Aegis Layer material
(code under ASAL-1.0). They do not apply to Apache-2.0 material, and they cannot bind someone who does none of those
things (section 9).

- **Free, no permission, no fee:** personal use, education and research; use inside any organisation of any size;
  modifying Aegis for yourself; building commercial software or client software with Aegis; forking, testing,
  running in CI, sharing a fork noncommercially and sending pull requests; writing genuinely free open-source
  integrations; using Aegis with any general-purpose editor, terminal, AI assistant, MCP client or CI system;
  training, books, consulting, support and one-off setup that do not host or operate Aegis for others; reading Aegis
  output and file formats, and saying truthfully that a product works with Aegis.
- **Needs written permission (free or paid, at the Licensor's discretion), if you use, copy, modify or share Aegis
  Layer material:** selling or commercially redistributing Aegis; embedding it in a commercial product, in software
  distributed in the course of a business, or in software that promotes a paid offering; white-labelling or
  reselling it; running it as a hosted or managed service for others, including a free tier of a commercial offering
  (a standing permission covers some noncommercial community hosting, section 10); and any commercial product or
  service whose customer-facing value is Aegis functionality, however Aegis is installed or reached.
- **Never claimed:** Aegis claims no ownership of, and puts no licence terms on, the software you build with it,
  its output, or code you write yourself.
- **Already-published Aegis stays Apache-2.0.** Every version published before the change keeps its Apache-2.0
  licence forever, for anyone, from any source. Anyone may build on that material, including commercially, without
  permission.
- **Licences go by whole file.** Moving or renaming published code never changes its licence. An Apache-2.0 file
  becomes ASAL-1.0 only by a reviewed, recorded reclassification that applies from then on (section 8A).

## 2. Freely permitted: examples

| You want to | Allowed? | Why |
|---|---|---|
| Use Aegis on your personal projects | Yes | B.3(a) |
| Use Aegis across a 50,000-person company, including its subsidiaries | Yes | B.3(b); "you" includes affiliates |
| Build and sell a commercial app, checked by Aegis in your pipeline | Yes | B.3(d); B.4: the app is yours |
| As a consultant, use Aegis to build software for a client and hand it over | Yes, unless what you hand over is itself a restricted offering | B.3(e); being paid to build is not Commercial |
| Run Aegis in your client's environment while you develop their software | Yes | B.3(e) |
| Modify Aegis for your team | Yes | B.3(c) |
| Use Aegis from VS Code, a terminal, or an AI assistant that supports any MCP server | Yes | B.3(h), "General-Purpose Tool" |
| Fork Aegis on GitHub, keep the fork public, open pull requests | Yes | B.3(g), Community Development |
| Run Aegis in CI on an open-source project you maintain or contribute to, on any CI provider | Yes | Community Development (ii) |
| Publish a free, MIT-licensed editor extension for Aegis, accepting donations | Yes | Free Community Integration; donations are not Commercial |
| Publish a free open-source GitHub Action that installs Aegis from the official release and runs it | Yes | Free Community Integration; it includes no Aegis code |
| Share a modified copy of Aegis with a friend or on a public mirror, free | Yes | B.8, with the licence, NOTICE and modification marks |
| Package Aegis unmodified for a free Linux distribution, a free public mirror or a free container image | Yes, if the distribution is not Commercial | B.8 |
| License your fork's own new code, or your integration's code, under an OSI-approved licence | Yes; the Aegis parts stay under ASAL-1.0 | B.8 last sentence, B.7 |
| Paste Aegis findings into a bug report or blog post | Yes | Output is yours (B.3, B.4) |
| Build a tool that reads Aegis output or Aegis file formats, or say truthfully that your product works with Aegis | Yes; these do not count toward any commercial indicator | "Commercial Aegis Offering" last sentence; B.11 |
| Teach a course using Aegis at a university | Yes | B.3(a) |
| Sell training, write a book, or sell a support contract about Aegis, without hosting or operating it for others | Yes | B.3(i) |
| Install and configure Aegis once for a client, for a fee, who then runs it themselves | Yes | B.3(i); ongoing operation is different (section 3) |
| Use Aegis inside your own company together with a vendor's product | Yes; only the vendor may need permission | B.5A |

## 3. Needs written permission: examples

These examples apply to people who use, copy, modify or share Aegis Layer material, for example to build, test,
demonstrate or support the offering. The licence cannot reach someone who never does (section 9), and it does not
restrict Apache-2.0 material.

| You want to | Why it needs permission |
|---|---|
| Sell a paid wrapper around Aegis | Restricted Offering (e) and possibly (a) or (b) |
| Sell a dashboard designed to manage Aegis installations | (e): manages Aegis; built specifically for Aegis, customer-facing |
| Sell an orchestration platform whose advertised features rely on Aegis | (e): advertised functionality needs Aegis; judged by its descriptions, defaults and onboarding, even if it never names Aegis |
| White-label Aegis under your brand | (c) |
| Sell a paid Aegis-specific plugin or extension | (e); not a Free Community Integration (Commercial) |
| Sell a product that tells customers to install Aegis themselves to get an advertised feature | (e), indicator (5); the separate install does not change the classification (section 9 explains the limits) |
| Run a service that exposes Aegis checks to your customers through an API, MCP or a web UI | (d) and (e) |
| Offer an Aegis integration as a paid feature, subscription benefit, add-on, or part of a broader paid product | (e); "Commercial" covers all of these |
| Offer a free tier of a commercial service that runs Aegis for users | (d); a free tier of a Commercial offering is Commercial |
| Bundle Aegis inside a commercial product, even as a minor component | (b) Embedding |
| Sell copies of Aegis, or include it in a paid distribution | (a) |
| Operate Aegis for a client on an ongoing basis, including inside the client's own infrastructure | (d) managed service. Signs: you keep running it after handover, the client gets Aegis results from you regularly, or your fees track its use |
| Build a restricted offering (for example a paid Aegis wrapper) for a client company that will sell it | B.5: permission before you deliver it; B.3(e) does not cover it |

Permission may be free, may carry conditions, and is given in writing, either for a named grantee or as a standing
permission for everyone (B.5, B.6).

## 4. Harder cases

| Case | Position | Deciding factors |
|---|---|---|
| A free, noncommercial hosted Aegis instance for a community (no ads, no paid tier) | Needs permission by default. Standing permission SP-1 (section 10) covers it if it serves open-source projects, education or the host's own community and is not advertised as a product | Restricted Offering (d) |
| A paid general-purpose MCP client or IDE that lists Aegis among compatible servers, or ships a ready-made Aegis configuration | Listing, documentation and a ready-made configuration the user chooses to enable: free. A headline Aegis feature, pricing or gating on Aegis, or installing or enabling Aegis by default: needs permission | "General-Purpose Tool" |
| A free open-source integration published by a company that sells a paid product | Free only if it is not a promotion of the paid product and the paid product does not rely on it for Aegis functionality. Otherwise it is not a Free Community Integration and needs permission | Free Community Integration (2) and (6) |
| An open-core integration: free core, paid "pro" tier | The free core can be a Free Community Integration only if it is separable and the paid tier does not rely on it; the paid tier needs permission | (2), (6) and (e) |
| Paid consulting to install and configure Aegis for a client who then runs it themselves | Free. Ongoing operation for the client is a managed service and needs permission | B.3(i) and (d) |
| A managed service provider operating Aegis inside a client's infrastructure | Needs permission: managed service | (d) |
| Closed-source freeware that bundles Aegis | Free if it is not Commercial, is not distributed in the course of a business, and does not promote a paid offering; it must carry the licence and NOTICE and must not be called open source. Otherwise needs permission | (b) |
| An internal platform team building a dashboard to manage Aegis for its own engineers | Free: internal Use, including affiliates | B.3(b) |
| A SaaS product that uses Aegis only on its own code | Free | B.3(d) |
| A SaaS product that runs Aegis on customer-submitted code and shows customers the results | Needs permission | (d), (e) |
| A commercial CI provider offering a built-in "Aegis step" | Needs permission if offered as a feature; a community-published free step on its marketplace is free | (e) indicators; Free Community Integration |
| A free bot or app that runs Aegis on any project that installs it | Not covered by the CI freedom (ii). Needs permission unless SP-1 covers it | Community Development (ii); (d) |
| A consultant delivers client software that contains Aegis code, for the client's internal use only | Free, also when you are paid, if the software is made to that client's order. The Aegis parts stay under their licence. Selling copies of Aegis itself, or a product that you also offer to others, needs permission | B.3(e) |

When in doubt, ask (section 10). The Licensor can publish standing permissions that settle a whole category.

## 5. How the commercial test works

The question is the **nature and purpose** of a commercial offering, not its architecture. The test applies only to
a commercial offering that runs, hosts, installs, invokes or manages Aegis, or that tells or arranges for customers
to install, run or connect it. Such an offering needs permission when it commercialises, exposes, packages, manages
or substantially depends on Aegis functionality as a customer-facing feature.

Indicators (no single one decides). They are judged from the offering's descriptions, defaults, onboarding and
documentation, not only from whether it uses the word "Aegis":
1. it presents Aegis functionality, or management of Aegis, to customers as a feature;
2. it is priced, gated, tiered or bundled on that functionality;
3. advertised functionality does not work, or works materially less, without Aegis;
4. it is built specifically for Aegis rather than for programs in general;
5. customers must install, run or connect Aegis to get functionality it advertises.

Reading or writing Aegis output or file formats, and saying truthfully that a product works with Aegis, do not count
under any indicator by themselves.

The licence classifies an offering the same way whether Aegis is bundled, installed separately, hosted remotely,
distributed separately, or reached through MCP, a command line, an API, a subprocess, a plugin, an extension, or
local or remote execution. Whether this reaches anyone who never uses Aegis is untested (section 9).

**General-purpose tools stay free.** An editor, terminal, shell, AI assistant or MCP client, CI runner, task runner,
package manager or container platform that can run arbitrary tools does not need permission because its users run
Aegis with it. It may list Aegis, document it, and ship a ready-made configuration that users choose to enable. It
needs permission only if Aegis is a headline feature, is priced or gated, or is installed or enabled by default.

## 6. Free community integrations: the conditions

An integration, extension, plugin, adapter or tool is a Free Community Integration when all six hold:
1. its own source is published under an OSI-approved licence and anyone can get, use and modify it free;
2. it is not Commercial and not part of, or a promotion of, a commercial product or service (donations are fine);
3. if it includes any Aegis code, rules or data, it carries the licence and NOTICE, marks modified files, and says
   that part is under ASAL-1.0 and is not open source;
4. it keeps every licence, copyright and attribution notice and does not suggest endorsement;
5. it is not itself a hosted or managed Aegis service;
6. it is not published, commissioned or directed by, or for, a company whose paid product relies on it for Aegis
   functionality (donations and sponsorship are fine).

You may share Aegis code as part of a Free Community Integration (B.8). Your own code in it stays yours, under your
licence. Others who use your integration commercially in a way that is a restricted offering still need permission
themselves.

## 7. Contributors

- **You need no agreement** to use, fork, modify, test, run CI on, or open pull requests against Aegis.
- **To have a contribution merged**, write once in a pull request: `I accept the Aegis Contributor Terms 1.0` (or
  tick the box with that text in the pull request template). It covers that pull request and later ones.
- **Your statement is the acceptance.** The maintainer records it; a missing record does not reduce your rights.
  The record is public, so it holds only your public account name.
- **You keep** your copyright and every other right. You can use your contribution anywhere else.
- **You grant** everyone the licence of the file your contribution goes into. A contribution to an Apache-2.0 file
  stays Apache-2.0 for everyone, permanently. You grant the Licensor the right to maintain, modify, distribute and
  license it as part of Aegis, including in written permissions, free or paid. That grant does not cover a later
  version of the licence.
- **You say** if AI tools generated a material part of your contribution.
- **The project promises** never to revoke or narrow a licence already granted for your contribution, and keeps
  your authorship in the Git history (including "Co-authored-by" lines when a pull request is squashed). It does
  **not** promise to merge, keep, host, maintain, support or ship it.
- **If a file you contributed to is reclassified** (section 8A): if your contribution stays in it, the Licensor
  needs documented rights to do that, including your written consent where that is required. If your contribution
  was independently and completely replaced, your past contribution alone does not block the change. Earlier
  versions stay Apache-2.0, and your attribution stays.
- **Versions:** the acceptance record names the version and the terms file hash. A material change makes a new major
  version that needs a new acceptance and applies only to later contributions. Each new version is published with a
  list of changes at least 30 days before it applies.
- **Past contributions are untouched.** Everything contributed before the change, and anything you contributed
  before accepting, stays under its original terms (Apache-2.0). Nobody is asked for retroactive consent.

## 8. Apache-2.0 material and mixed files

- Everything published before the Cut-over stays Apache-2.0, every file and version, forever, for anyone who gets
  it from any source (A.1).
- **Licences go by whole file.** A file that existed before the Cut-over stays Apache-2.0, even when it is edited later,
  unless it is reclassified (section 8A). A file created after the Cut-over is under ASAL-1.0, unless Apache-2.0 code of
  Aegis was moved, copied, renamed, split, merged, reorganized or adapted into it; then it is Apache-2.0. A new
  directory can be declared ASAL-1.0 as a unit, with the same rule for each file in it (A.3). There is no line-level
  licensing.
- **Moving code never changes its licence.** Moving, renaming, merging, rebasing, squashing, copying or reformatting
  Apache-2.0 code of Aegis does not make it new. It stays Apache-2.0 wherever it goes (A.3).
- Any file containing material someone else holds copyright in (other than an accepted contribution), or whose sole
  ownership the Licensor cannot show, stays wholly Apache-2.0, whether or not it is listed anywhere (A.2). NOTICE
  gives the attribution for those files and their holders.
- **Editing files as a contributor.** You may edit any file. Your edit takes that file's licence. An edit to an
  Apache-2.0 file is Apache-2.0; an accepted edit to an ASAL-1.0 file is ASAL-1.0 (Contributor Terms clause 3).
- Work done before the Cut-over and not yet published is licensed by how it is first published: as its original commits,
  Apache-2.0; only as new replayed commits, ASAL-1.0, except edits to files that were already published and new files
  with Apache-2.0 code of Aegis in them, which stay Apache-2.0; never published, not licensed (A.4).
- **Which licence a file has** is shown by the Layer record: an SPDX header in every file created after the
  Cut-over, a path table (REUSE.toml) for older files, and a register of reclassifications. NOTICE carries
  attribution only and does not set any licence. If the record is wrong, the file is Apache-2.0 until it is
  corrected (A.6).
- Package metadata states `Apache-2.0 AND LicenseRef-Aegis-Source-Available-1.0`, because a distribution made after
  the Cut-over contains both layers. Releases made before the Cut-over are Apache-2.0 only. The OSI classifier is
  removed because the package as a whole is not OSI-licensed.
- If you bundle Aegis in your own package, keep both licence identifiers in your metadata and ship the licence files
  and NOTICE with it.

## 8A. Can an Apache-2.0 file ever become ASAL-1.0?

Yes, but only by a recorded reclassification. It never happens automatically.

- **The default is by whole file.** Older files stay Apache-2.0. Code moved out of them stays Apache-2.0 wherever it
  goes.
- **What can qualify.** A file that was rewritten or replaced for engineering reasons, where the new content contains no
  Aegis code that was published under Apache-2.0. Rewriting a file just to change its licence is not a reason, and
  neither is splitting code into artificial pieces.
- **The steps.** The proposer records why the rewrite was needed, who wrote each line, which AI tools were used and
  whether the old file was consulted. They state that no Aegis code published under Apache-2.0 remains, except code of
  someone else as described next, and that any code of someone else that remains is covered by documented rights. An
  independent reviewer checks the facts. The Licensor approves the exact file and commit, with legal review where
  necessary, for example where the old code was consulted.
- **Tools only point.** Line counts, similarity scores and commit counts can put a file on a review list. They never
  decide.
- **It looks forward only.** A reclassification starts at a named commit. Every earlier version stays Apache-2.0.
  Your copy of any earlier version stays Apache-2.0. Where the new file is still derived from Apache-2.0 code, the
  Apache-2.0 conditions for that code continue.
- **Other people's code.** If someone else's code stays in the file, the project needs documented rights to keep
  it, including their written consent where that is required. If their code was independently and completely
  replaced, their past contribution alone does not block the change. Their attribution stays.
- **Limits.** This is the project's own rule for its own files. Whether a rewritten file is legally free of the old
  code is a legal question. The project does not claim more than its review shows.

## 9. What the licence can and cannot do

This section is deliberately plain about limits. It is not legal advice.

- The licence binds people who use, copy, modify or share Aegis Layer material. If a company runs that material to
  build, test or support a commercial Aegis offering, the licence asks it to get permission before offering it (B.5).
  How far that reaches has not been tested in court.
- It **cannot** bind a company that never uses, copies, modifies or distributes Aegis. A program that only calls an
  Aegis installation someone else made, and contains no Aegis code, may be outside copyright entirely.
- It **cannot** restrict Apache-2.0 material. Anyone may build a commercial product, including a wrapper, on Aegis
  code published under Apache-2.0, without permission. The Licensor accepts this.
- The licence treats an offering the same way however Aegis is installed or reached. Whether that reaches anyone
  who never uses Aegis is untested; no precedent was found that does this.
- How strongly it binds a user depends on how the licence was accepted and on whether a court treats the permission
  requirement as a condition of the licence or as a contractual promise.
- Copyright does not protect functionality, interfaces or data formats as such. Anyone may study how Aegis works and
  write their own compatible software. In the EU some of these rights may not be removable by contract, and the licence
  does not try to remove them.
- Trademark law lets anyone say truthfully that their product works with Aegis, but not suggest endorsement.
- Aegis has no licence checks or licence keys and sends the Licensor no data about your use (B.15). What it records
  stays on your own systems; `PRIVACY.md` has the details. Compliance relies on the licence, permissions and good faith.

## 10. Asking for permission

Write to nseney1@gmail.com with who you are, what you want to do, which parts of Aegis, how it is delivered and
to whom. An individual permission is written, names you, covers only what it says, and may be free. Silence or
conversation is not permission.

### Standing permissions

A standing permission is a written grant from the Licensor that applies to everyone who meets its conditions (B.6).
Unlike the examples in this FAQ, it is a grant, not an explanation (B.17).

**SP-1 Community hosting.** You may operate Aegis Layer material as a hosted or remotely accessed service for others
without individual permission, if all of these hold:
1. the service is not Commercial;
2. it serves open-source projects, education, or the host's own community (for example a university's students and
   staff, or the members of a consortium that runs it);
3. it is not advertised as a product or service; and
4. it keeps the licence, NOTICE and attribution, and does not suggest endorsement.

SP-1 does not cover a managed service for a client, a free tier of a commercial offering, or a commercial Aegis
offering. A change or the end of SP-1 is published here at least 30 days before it applies (B.6).

## 11. No conversion

The licence never converts to another licence on a date or event (B.14). Apart from the rights that contributors keep in
their own contributions, only the Licensor can relicense the Aegis Layer, and no relicensing reduces an existing
Apache-2.0 grant or a licence already granted for a contribution. A reclassification under A.7 is not a conversion: it
is reviewed, approved and recorded one file at a time, from a named commit forward.
