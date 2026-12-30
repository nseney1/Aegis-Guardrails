# Aegis Contributor Terms 1.0

## Your rights as a contributor (plain summary)

| | |
|---|---|
| **No agreement needed to** | use, fork, modify, test, run in CI, share your fork (not commercially), open issues and pull requests |
| **Needed only when** | you ask for your contribution to be merged into the Aegis project |
| **How** | once, write `I accept the Aegis Contributor Terms 1.0` in a pull request (a ticked checkbox with that exact text in the pull request template also counts). It covers the pull request you write it in |
| **You keep** | the copyright and every other right in your contribution; you may use it anywhere else, any way |
| **You grant** | everyone: the licence of the file it goes into when it is merged. A contribution to an Apache-2.0 file stays Apache-2.0 for everyone, permanently. The Licensor: the right to maintain, modify, distribute and license it as part of Aegis, including in written permissions (free or paid) |
| **You promise** | you have the right to contribute it; you name anything you did not write; you say if AI tools generated a material part of it |
| **The project promises** | licences already granted for your contribution are never revoked or narrowed; your authorship stays in the Git history |
| **The project does not promise** | to merge, keep, host, maintain, support or ship your contribution in any future release |
| **Reclassification** | a file you contributed to can change from Apache-2.0 to the Aegis licence only from a named commit forward, after review and the Licensor's approval. If your contribution stays in it, the Licensor needs documented rights to do that, including your written consent where that is required. If your contribution was independently and completely replaced, your past contribution alone does not block the change. Earlier versions stay Apache-2.0, and your attribution and the licences already granted stay |
| **Earlier work** | anything you contributed before accepting (except in the pull request where you accept), and everything contributed before the Cut-over, stays under its original terms (Apache-2.0) |
| **New version** | a material change gets a new major version, announced with a list of changes at least 30 days before it applies; your acceptance of 1.0 never covers 2.0, and 2.0 never applies to what you contributed under 1.0 |

## Terms

```
Aegis Contributor Terms, version 1.0 ("ACT-1.0")

1. Who and what. "You" means the individual who submits a
   Contribution. If you contribute for an employer or another entity,
   say so in the pull request; the entity may also accept these terms
   with the optional Entity Acceptance below. "Contribution" means
   code, documentation, tests, rules or other material you submit to
   the Aegis project for inclusion while these terms cover you
   (clause 9). "Licensor", "Aegis Layer", "Apache Layer", "Cut-over",
   "Published", "Published Material", "Layer record",
   "Reclassification" and "Project Licences" (Apache-2.0 and
   ASAL-1.0) have the meanings in Section A and ASAL-1.0 of the Aegis
   licence terms (LICENSES/LicenseRef-Aegis-Source-Available-1.0.txt).

2. You keep your rights. You keep the copyright and every other right
   in your Contribution. These terms transfer no ownership and give
   no exclusive right to anyone. You may use, license, publish or sell
   your own Contribution in any way, outside Aegis, without asking.

3. Licence to everyone. You license each Contribution to everyone under
   the Project Licence of the file it goes into when it is merged:
   Apache-2.0 for an Apache Layer file, ASAL-1.0 for an Aegis Layer
   file. A Contribution to an Apache Layer file stays licensed to
   everyone under Apache-2.0 permanently, in every version that contains
   it, even if the file is later reclassified (clause 7(d)). A new file
   you add takes the layer Section A gives it: Aegis Layer for a file
   first created after the Cut-over, unless Apache Layer material was
   moved, copied or adapted into it (Section A.3).

4. Licence to the Licensor. You also grant the Licensor a perpetual,
   worldwide, non-exclusive, no-charge, royalty-free, irrevocable
   licence to use, reproduce, modify, maintain, distribute and
   sublicense your Contribution as part of, or together with, Aegis,
   under the Project Licences and under written permissions given
   under ASAL-1.0 B.5, whether those permissions are free or paid.
   This licence does not cover a later version of ASAL; a later
   version needs your acceptance of a new major version of these
   terms (clause 10).

5. Patents. You grant everyone who receives Aegis a patent licence
   for your Contribution on the terms of Apache-2.0 section 3,
   including its termination on patent litigation.

6. Your promises. You confirm that:
   (a) you have the right to make the Contribution under these terms;
   (b) if anyone else (for example an employer or a client) may hold
       rights in it, you have their permission or contribute for them
       with authority, and you say so in the pull request;
   (c) you have identified any part you did not write, with its
       source and licence; and
   (d) you say in the pull request if AI tools generated a material
       part of the Contribution.
   You will tell the project if any of these stops being true.

7. Licensor's promises and their limits.
   (a) The Licensor will not revoke, and will not try to narrow, any
       licence granted under clause 3 for a Contribution that has been
       Published. Anyone who received it under a Project Licence keeps
       that licence. This is what "continued availability" means: once
       a version that contains your Contribution is Published, the
       licences for it in that version are not withdrawn. It is not a
       promise to keep hosting it (see (c)).
   (b) The Licensor will keep your authorship in the Git history of the
       Aegis repository and will keep every notice the Project Licences
       require. When a pull request is squashed, its contributors are
       kept as "Co-authored-by" lines. The Licensor will also list
       contributors, by the public name they use, in NOTICE or a
       CONTRIBUTORS file.
   (c) The Licensor need not accept, merge, keep, host, maintain,
       support, document or include any Contribution in any release,
       and may change, replace or remove it in later versions.
       Removing it never revokes a licence already granted.
   (d) Reclassification. If the Licensor reclassifies, under Section
       A.7, an Apache Layer file that contains or contained your
       Contribution:
       (i) if the new version keeps any of your Contribution, the
           Licensor must first have documented evidence that it has
           sufficient rights to do so, including your explicit written
           consent where that is required;
       (ii) if your Contribution was independently and completely
           replaced, as shown by documented provenance and review, the
           fact that you once contributed to the file does not by
           itself prevent the Reclassification;
       (iii) replacing your Contribution does not by itself make the
           file eligible, and does not end any obligation that
           applies, such as notices, attribution, patent licences or
           the Apache-2.0 conditions where a derivative work remains;
       (iv) a Reclassification applies only from a named commit forward.
           It never revokes or narrows the licence anyone already has
           for your Contribution, including under (a). It never removes
           your attribution or your authorship in the Git history.

8. No other obligations. No fee is paid either way. You need not provide
   support. Except for your promises in clause 6, Contributions are
   provided "as is", without warranties or conditions of any kind,
   express or implied.

9. Acceptance and records. You accept these terms once, by writing
   "I accept the Aegis Contributor Terms 1.0" in the description or a
   comment of a pull request you open. A ticked checkbox with that exact
   text in the pull request template counts. A Developer Certificate of
   Origin sign-off does not by itself accept these terms. Your statement
   is your acceptance. It covers the Contribution in the pull request
   where you make it, and later ones. The maintainer records, before
   merging: your account name, the pull request number and link, the
   comment or description that contains the acceptance, the UTC date and
   time, the version accepted ("ACT-1.0") and the SHA-256 of the terms
   file of that version. The record is evidence of your acceptance; a
   missing or wrong record does not reduce your rights. Records hold
   public account names only and are kept with the project
   (docs/contributor-acceptances.tsv). The record is public: do not give
   an email address or other personal data you do not want published.
   Your account name or the name you use publicly is enough. Where an
   Entity Acceptance is signed, the public record shows only the name of
   the entity; the name and title of the signer are kept private. The
   project merges a Contribution into an Aegis Layer file only if it is
   covered by an acceptance. If you send a Contribution another way, for
   example by email or in an issue, the project will ask you to accept
   these terms in a pull request before it is merged. These terms apply
   only to Contributions you submit after accepting them, or in the pull
   request where you accept, never to anything you contributed before.

10. Versions. Each version of these terms has a number.
    (a) A minor version (1.1, 1.2) may only correct errors, clarify
        wording, or update contacts and links, and may not widen the
        rights you grant, narrow the rights you keep, or add to your
        promises. An acceptance of 1.0 covers later 1.x versions.
    (b) Any other change is a material change and gets a new major
        version (2.0). A change is material, for example, if it widens
        the rights you grant, covers a later licence version, narrows
        the rights you keep, adds to your promises, or changes how
        your Contribution may be licensed. It applies only to
        Contributions you submit after you accept it. Until you do,
        the project will not merge new Contributions from you that
        need it.
    (c) A Contribution stays under the version that covered it when it
        was submitted.
    (d) Each new version, minor or major, is published with a list of
        what changed from the previous version, at least 30 days before
        it applies to new pull requests.

Optional Entity Acceptance: "(entity) accepts the Aegis Contributor
Terms 1.0 for Contributions its personnel make on its behalf.
Signed: (name, title, date)."
```
