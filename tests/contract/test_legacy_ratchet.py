"""Whole-tree vocabulary ratchet (ADR 0005 AD-6).

Count identifiers, text, comments, docstrings and file names in every Git-visible
file. Explicit history, immutable evidence and technical English exemptions are
recorded separately from per-file counts.

Threat model: accidental reintroduction. Deliberate obfuscation is outside scope.
Exemption policies and deferred count ceilings require source review to expand.

    PYTHONPATH=. python3 tests/contract/test_legacy_ratchet.py --write
"""
from __future__ import annotations

import ast
from collections import Counter
from contextlib import contextmanager
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tokenize

import pytest

SCANNER_DIR = Path(__file__).resolve().parent
REPO = SCANNER_DIR.parents[1]
RECORD = SCANNER_DIR / "legacy_ratchet.json"
REQUIRED_WORDS = (
    "soma", "cell", "genome", "enzyme", "wall", "membrane", "vacuole", "organ", "organelle",
    "telomere", "chloroplast", "plasmodesmata", "immune", "phylogeny", "mitosis", "apoptosis",
    "spore", "mycelium", "thorn", "bedrock", "mulch", "nucleus", "cytoplasm", "ribosome",
    "symbiosis", "germline", "phenotype", "genotype", "organism", "metabolism", "homeostasis",
)
ZERO_ROWS = (REQUIRED_WORDS[0] + "_imports", REQUIRED_WORDS[0] + "_classes", REQUIRED_WORDS[8] + "_type_literals")
SNAPSHOT_ROW = "contract_snapshots"
_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")





# Phrase rules are location independent and pinned here; the record may only shrink them.
DEFAULT_ENGLISH_PATTERNS = frozenset({
    rf"(?i:{REQUIRED_WORDS[4]}[ _-]?(?:clock|time))",
    rf"(?i:{REQUIRED_WORDS[4]}[ _-]+of[ _-]+(?:text|prose))",
    "CLAUDE_CODE_USE_" + REQUIRED_WORDS[19].upper(),
    rf"(?i:(?:table|str|rendered|json|tsv)[ _-]+{REQUIRED_WORDS[1]}s?)",
    rf"(?i:(?:javascript|code[ _-]mode|code|execution|exec)[ _-]+{REQUIRED_WORDS[1]}s?)",
    rf"(?i:known[ _-]+{REQUIRED_WORDS[1]}[ _-]+shapes?)",
})
EXEMPT_FILE_KEYS = frozenset({
    'docs/hierarchy-dogfood.md',
    'tests/contract/legacy_ratchet.json',
    'tests/contract/public_names_4_3_3.json',
})
DEFERRED_COUNTS = {
    '.aegis/rules/boundaries/boundary-' + REQUIRED_WORDS[3] + 's.md': (0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    '.aegis/rules/contracts/contract-integrity-index-canonical-form.md': (0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    '.gitignore': (19, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    'MANIFEST.in': (1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    'NOTICE': (1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    'tests/conftest.py': (3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    'tests/unit/cli/test_hook_run.py': (2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    'tests/unit/mcp/test_mcp_argument_values.py': (0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
}
ORDINARY_ENTRY_KEYS = frozenset({
    '05bee4e181f5978dcd3c5360cf6a6968a5c225b370e7d13cc9399ad54d6d2d93',
    '09af018d486302ef9ce9f48d54ecb2ce786215680459a819cff29569a512bd3c',
    '0a99c26732ae0a1b3e594c6120b8ba6c39ee364d02cf535feeb2cefd2dd50612',
    '0bb90f21e64fbf5f27e604b75a8f7f0231bdece288045280973f10d9cba44a9b',
    '0c658d20d44058b6cc79504c45609629224241e7c12cea65bab95ccf3412f602',
    '0eb315b4ace7a0132dea7210755e2d285210cef5f6d0c759a6ef6c3dfbced003',
    '13b072dbd00946a109249c0ad8cefb8e8371d7fb3d4dce0d6758c5991113bbdd',
    '14492b204cd39086cde3d43f09bcd330c97f7e8037dc61b58960b365d53967dd',
    '162dfb9d460ce4d0a0cbeb7ab9a9eff400446dd21621f469838db7390a10e23b',
    '1709a6db7b7ee052f0e3ecbba716344f9569dab165cb6ac2c0a6c3209e88c6e4',
    '178ee309bfe92a52792e6e02389a3607c17fb8166f85e7773e96663a90bd0e6c',
    '1a10e581938fa55326acbcd35802de4721ea8a758bdab868613878056a6373f0',
    '1ba7def537ecdcd990f2b4130f6847d9e9ffa326ed1dcc6709d78b2edee66134',
    '1c47467534dac00923ead3b416e5085960058440dc2fbede9dc5fb078f008f9b',
    '226c042cf8b34358f12094257a3a85234fdac39e43f102198dc13266bb78f647',
    '22a70fe5f9565fa148bcfd052e8fe548f23fd402ff1afde2fa0512fa598bcf45',
    '28f6249d8dead08538e7da8a1496c33006dcb9ec44bbecbe3d8ffece9601b9f2',
    '29ddb2e195d1c0e423bd48e1f81c6b86996aa55d81ff359c168829096fafeeb6',
    '2a3b48e4e5034c27f6a66b426007b6fef4c3aab6a1cc86d71cd326a235ce25a0',
    '2ce2d47c8270fb2d36ec9663b7417360f4b3b6a3782d8c3b27c5f109be8a5601',
    '2f7694611c5ec1de5a1e66b3b460875fc2545c83dd700a5d66dff9644867b2b4',
    '315b0a45abf710987dbfae8690912d8abe7256227805e1d46df93237e8e018ac',
    '326d03dcf4a08db433f8a67fa66667446ec9f3fe16a1ff38628a04df80b10caf',
    '33746d5bc67eb295eaf2055bdb9c8fd4a4dfe8e06bb822128af4bdc9dd0b8447',
    '34f268053d481ce3ea53ae0275140ac3cfa591bf741dd622aaa9b449d95196c9',
    '3e1b226f0edccfdcd2d543afab1b5a548d8b6eb394413c8371e6e27d7191f765',
    '409bf89d24b7fb397498665c5b6ab7e5439bc73d697ea30507f199bb3463476f',
    '415f101c217a5443710b7d5f5867ba6c9f47cc8455174b07090c09f12758e267',
    '422ca353a91a286ab9420f5daf6c9f7cf6ad2bd44efb5dca6f0025b2fdb9cab4',
    '4586f0e748d6db8eaeaf1e3b465f5c3d7d0ea86b4341a28350810836e542fbff',
    '48643b8f97143533526290927880818145a9a518f1d966ba301f0b3bb3b3a0fc',
    '488cfa19233f8d0bec1b6c52fb096e29e75610e563a8c3a54679a727fef75545',
    '50ca722f41a88c389575bbe0afca9a9b8d962add8c63ffc79aef86973bbada5c',
    '534c887a90526462a2cdf1fa2dfd7983bea5a8b2e32da3e6408974398a507339',
    '540fd77e2db6db4daefd45bcd989f8229f2f5901d13045701a2cf1f5ba4d4142',
    '57360b9a909223ea5b1708508815e79906edada1190e1fd4dc86fabadecb4a87',
    '5a425c2c9c1e2f4354c51ca82a6f99df47f258a7b49da6e20d33fc45bf65ca4c',
    '6109fc86457f06f39031119e455d75ca287889687b6e656cf9230579b739bfce',
    '652716cf2d0a50138185bab4fcec5b6d39d53522c588e19e6b5ef91b67c3bd49',
    '6e83c546cee059b8e8f5c359010f8a2bd143e31e8889db811537f2459c8c22d7',
    '71778f7bd98f5fe9257d29937297391d198bfb9c5788b216fd668dc46394549d',
    '74b50e566d7e871df6ba92e2065cefa85e6396a59f0d8cacd1081edfb296a587',
    '7593795693244dc95152ae3a77778486055fbf52f377532e2d0c88bff23f08b7',
    '7ade0ca0087bf6cc8f7d46ea451dc7e484c3154c9af1f28c4fabcc5240ad9934',
    '7c1bf2f08b27dc7a7c64eae9ab3156153c62e2f9a15daf548dcd1558efbdf92f',
    '7c543097576febfaa0170fd8ef87b88bdbfd5478a85d9f91db10b8e17f1f0b05',
    '7e077f6982966da47c8e2214667b45981418dbb0386bbb908e38a8d4bbafe8c5',
    '7f410396f932d29d45fd6a10f93beeddebe38dc3b9bb5981e0db98b914eaef38',
    '83a1572a0aeb0c7d2203fdd9e47e02e5be19c56543e2d78e6fdc9209b3a29bad',
    '84ee6701b66e8473149ae55572e0f294cb3468ba6679d4d65753b7e0506bd308',
    '8c70312258b7ef18ec90025fb28509a04b54024cf2bac302a6f4216cf7d4e84c',
    '8e8d1f9022ee51edef3a098a2ad3dc75cfb1c4f32cfc94ac1835eefc4e591765',
    '8f47d3a2cd6d4675c17d0c710bf1ae7f42b9f7a62a9c6b57d412549506ed59d5',
    '8fd309e0ae368d9434f991218499ec0d81f8201b8b6fef8d803a0917ebbd18b1',
    '9156906c21b6d1b7dd91caf7423116c359c5df82b0b5e27ab09b48d01bc244a2',
    '92f3ef7f1d88223fa57354fabb4a18842ac4728b5a5ef3ad253149c826fbf4a5',
    '9365334f36e0d23ce1a3668b43650c79a8a00e06355b43c25cfb49b3c0869e20',
    '948eda1ad90ee6a9aec6c17e22da53515b70626e65139858d5f4a2f6ee1a207e',
    '96304aaa4a0a4de5da536b960c6318f44a25904091d55bc6d070eda15b265b30',
    '98af5e7069b04af0122655981db926e122e1655c4d704ab76134fca3e83bfaf0',
    '98c2336b34f6a96ecbfed25a2da9e6f679334df021333b6808d125377c2ff74f',
    '9ed6d76ea4ce738dfa64f64982ff0420168ea80602ae150cdec323b442716313',
    '9f69f898b6c354b19a6e7de6923e18f9c35f2e395faa2646cba50a60fc768ab0',
    '9fd69cb1901990b09458a4f5d75b21e456e66377eaf7607e2bdd92fa8dcdb614',
    'a2d70f6dcb445b9e3df3f164a5ce899545d5465617de3902837c5af6c0665005',
    'a6bc2b0ba672ee4e3ce026e5721ab8eddc8c989f08ddf10556bf79fbe4a16065',
    'a95cc65b11f322ee7b9232295d0d50f1642c43387a32b88bd418fddd46643d6e',
    'a991fe033153f71d80210f69ecb5c873ab3789e90ad6ff6d4c8acbfa24f1bf41',
    'aab82d1b157b1f05be1b641fb55f1b4a6080bc6a22f758b1ee3fb03d54af8f21',
    'ab9f009c405e5a6b307558ddc79cbbf008d2e95e7cbf64c54aa7804db37a5cdb',
    'b22494961696d4bfc386d7949a3b987b8195087ba6fcd2252dd30c2b2883ca2b',
    'b53809bef3a1669f2399aaec37fd3bd5198f86b2ffad2e2ad2c6d3abd3c62ac6',
    'bae276ea84d39fece89b4de7dfdac7b5ff87e5fd124744e80f60cb1f10301a02',
    'be0f5caa3a2757e3d061a3f9332012019d2aec39d0b023810c18fe63b68f4ae5',
    'bec8db55fd20b3f8e0b24df81df7c4ff6bf2f450048a0b7b4dd788a41350c3fe',
    'beef40bd34645e9cb827affe95625eaec5ed3737372102039c0f2d4b2715375c',
    'c1a28c62fa188a61b5dda6dc9e8736e0c7482713469823487d59bbb98097692e',
    'c36c6d99e32a1e433d5f8d644972579f8d0b1d739cb387d9ef04469ac256d19a',
    'c8521106aa5e0ac5d1479c4e48e2a03ebad7207820de6d0688066798f0171812',
    'c8698409f36303c673e3cca41113727c5e98bd6581f66ea9da951fa66e3a6f04',
    'c904182fa76fc59ce8846593715a33b5af712fa85f3b55948ce23aaf2572dd0a',
    'c94fe7f9f561435f32f1c98354223102251a6d9b1fd27933e312ad03422dcbe6',
    'cdbc6b57dde8aeb54d54a4cbea7dce883f282206861aec75091a631c13ab71dc',
    'ce3dc0aa68804d34242eac77939f2b3c6096e09de764fd2d9aef6158f7d837f7',
    'd7549fc1cb2d36d4a6d0bb7c39c1d23d97a6217b2c55064091acb0b91e765472',
    'd7f521f18987a5054601af021ba5b8e397a2fc75ecfc50ea1b11189b1ecd03d4',
    'd929b337a68dec74adef56e08e99ad0d83a0eba0e87e8795d2fa2a3af14fff53',
    'dd017cf622e7db45b715ef1a96a78ce2bf45de4b90d2d467baf024bd0620e935',
    'de602bdc03cb6d04b2d9cf1b8875f4dbb2e0fb5ae752de48b9db54c4d309d49d',
    'dedcb2d71ffd171a19ded842c099b7313917e7481392a43cbb74cdf40f4b01bb',
    'e218d260b1573f09b09330347bb1b42599bb1abe57d5149eb071b8a2cf7c7ca5',
    'e352975bf1436c34ce5c293e81e441bf9d9e71565d1809749a73ccb4f1af9829',
    'e4cd9ba73d21ab5c3996afa0b801ede9c5fbe344ed62256aadf771471249dc78',
    'e7786b626ae08170be02f23a8ec56a77e90884b055138a51cfe9fe970f6842c1',
    'e961a2e4abb14da8e6b11c5f1d1e52269bb434a418963af9f600d4e615fbe76d',
    'f012e59d9230077e13374263b666e7c34eeeaf08a9f68156d47d1f2ac2ec3fc4',
    'f01a83b0367e38cbd5618e55162d7b2ad391e2c4c432f149c9adff8adff4d85d',
    'f1c1270aab1c608cbf9af90acdfba9173b759bf7bf980a123acfa7423f0f7c28',
    'f45543bf71dcf592dfad919a0508105645d6bf02f1c9c49052b93ac357b271ea',
    'f5ebd86572053d9d94bd9fb6ee68ca5765fbaa18009a21ac8e94cd961a7702e9',
    'f5ff610c9b2a4e1c501ef281aab6ece6fdf149807c9d2c69a556dd15705bdea0',
    'f6d797f9da832da3bb42835525b6482f2909035f2789b87884362e3ffddc1bfb',
    'f77dc6d787213951c6e73ae632688336d0ef48e308ad8b97c153e2d3e01cb8dd',
    'f8e22b8823ffd10e950624369a8a2ed335adf26b6164875a6135bb658450e919',
    'fd1dc8e5927b9c8a85ab7c7911e9be70dd01ce95b957f1fa8310a82277aa3bf8',
    'fe20657b1f1ea826ebad074c0737276f26985d9192ab8bd1c815f95732e2a39c',
    'ffa4fbe9975b6fb60c1b327762730c516ba5109dc9c4567706d5f7775363a484',
})
DOCUMENTED_REMOVAL_KEYS = frozenset({
    '1a5beee1fdf0b00496c8e0fd3e0197d6d49d83b4702d6d6c7472a6e520f4ef75',
    '4ffe366a5f4c510279f93f687887e10db29290f52e86dd672c95f557a5c83ae0',
    '713681de1ff6b2732c47dc8f2aefb04fba618c9b08ea6f704129eed54bb796ed',
    'a8dab479bf2a2f7d9dab291456ff5de03118dbe7a15e05b8e7c00b06fc9b922b',
    '17aa8cfe3fcb5f1907496c6971c389b0946bede26f52ed1c1f15e2081140f871',
    'b5599413b222c6c570197db50acf4ac4bcdd90bbc918a90340ffef4d0e688802',
    '6abc808f788718304b4b01b89879a8bb15612a74c1c15f43491560cc10e68f29',
    '9a487dd525741d9695be069a2b2b34e3e9c8578b00fad133098688bcd6299baf',
    '9b32844ac55323953b7c66d92e51dc61bb9f8cde0820daf27852d3982623fc59',
    '45fe12b373ef93c47ad653f87f6c0c8632accb8c18c2bfba5ed4de6eb762ee02',
})
RELEASE_HEADING_KEYS = frozenset({
    '4568711dff3254c9cf7a6d64239b60f2c17b635a23392b2b3067ad1d382b1ebd',
    '2b6df90926bbc01023998c7d31d4e66b926d77e997085317418de94cda46e47b',
    '51fb84637e777346b4dac569ec87603c05951dd034b748421a4d309342d84ec7',
    'addb8b2db2602da78fca1b6fb97db72ff9dd1a37dc2184faccd1d3fd0da78164',
    '31e7781675c4bf8fc5b5637e62a7e294f2009983f8787fc0f24a086c80cb55f3',
    '29e7aa327fc4a18983cacb61f7b644df3eeff5862012d84ca1e56c6c956db3b5',
    '6d48ac86f1661adcf2b4cecd74808b987fc4fbdaff3b9b31b381edee94f2e142',
    'cd443990fdc75c79f627e6accecd4b13b24d0fc3d7fe3c2a110761acc23c98e3',
    'ee133b50af9f288077e03b9faa50c2bf83c84d470e15455f8ff7394d4f0f8246',
    '9a0ae8613e9874e86a17d03db0e20805c0e956e1291a8c24e4730d22776943b0',
    '4deff91536d27d7df4c25325dba584970a09500a23a2ed1ff288f5b9484f9a60',
    '6a564bf266e9fcf0f155dbc1d8d10f5dc3deb1716423d749db2f1fdc4fe39052',
    'eaf608689b33dec46328da4b816be5cd599d490a700ddbb89e3fd65ba7ab2afa',
    '38b33fda32d83445f6261a012d055f780c6ccc20b6560d79ff1d7a24257075b2',
    'b3fcb212dfe7ce87208cb3ea9ef5cfdabd5364a7e7c4a9e71118fafec68d936b',
    'af39f02887e52f7e4c2cc913b9589c5f10cc38885c46b87d6ba3662a13f93938',
    'b0fad5ca918f7666a9fa53a5c742bfc979db85bb0bb6e131f7a2eac443dff327',
    '8d389f7c9a1bb553448a22e9ec29f6506b9452fdd64938bf7da477842c14fa75',
    'd3f0c33229116f5011ffda0b1a77e88005883bc9733977b472b744167fa1ba12',
    '73b07c2ce90372294449ccc78a78a0c64847749bcd380b4f5c5bbedb4fdd60d2',
    'b5f97224ada943789f729cf3d619b53bf4c5c2e1399be74ab4d16b5c134415c8',
    '6edc8fb16f3307598eeb5eb5f2d574875c537e28303e34065794b1392d88e2c7',
    '31acb5bc8ade149669addc86d64dd644df470fdf3edf451f1692286616523e33',
    '973921d1ca3a869dff45f43b2e396d1699587d37ef09793f6d666c61d9894ba6',
    '3544922a8ceb9d39c400e40c90a75b064b51e83e0fbe66efc414706d3c1aef15',
    '54f3db9dde49fcafd48e7bf844b559c2b485828451dc161c8c54d5cae58f3255',
})

HISTORICAL_RECORD_IDS = frozenset({
    'DEBRIEF-001',
    'DEBRIEF-002',
    'DEBRIEF-003',
    'DEBRIEF-004',
    'DEBRIEF-005',
    'DEBRIEF-006',
    'DEBRIEF-007',
    'DEBRIEF-008',
})


def _filtered_counts(texts, words, patterns):
    for pattern in sorted(patterns):
        texts = [re.sub(pattern, " ", text) for text in texts]
    return _word_counts(texts, words)


def _ordinary_key(entry):
    identity = {key: entry[key] for key in ("file", "text", "occurrence", "counts")}
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def _mask_history(source, rel, history):
    lines = source.split("\n")
    records = {}
    for entry in history:
        if entry["file"] != rel:
            continue
        if "release_headings" in entry:
            released = False
            for index, line in enumerate(lines):
                if line.startswith("## "):
                    released = line in entry["release_headings"]
                if released:
                    lines[index] = ""
        elif "record_ids" in entry:
            remaining = Counter(entry["record_ids"])
            for index, line in enumerate(lines):
                if not line.strip():
                    continue
                if index not in records:
                    records[index] = json.loads(line)
                record = records[index]
                key = record.get("id") if isinstance(record, dict) else None
                if remaining[key]:
                    remaining[key] -= 1
                    lines[index] = ""
        elif "lines" in entry:
            remaining = Counter(entry["lines"])
            for index, line in enumerate(lines):
                if remaining[line]:
                    remaining[line] -= 1
                    lines[index] = ""
        else:
            start = lines.index(entry["start"])
            end = lines.index(entry["end"], start + 1)
            lines[start:end] = [""] * (end - start)
    return lines, records


def _regular_bytes(path, before):
    """Validate and read one opened object, including platforms without no-follow."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode)
                or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)):
            raise ValueError("cannot read listed text file")
        # Retain ownership even if fdopen itself raises.
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def _tracked_text(path, root, tracked=True, expected_type=None, *, encoding=None):
    """One read boundary for both counters, including every post-listing touch."""
    import codecs

    try:
        before = path.lstat()
        mode = before.st_mode
        if expected_type is not None and stat.S_IFMT(mode) != expected_type:
            raise ValueError("cannot read listed text file")
        link = stat.S_ISLNK(mode)
        if not link and not stat.S_ISREG(mode):
            if tracked and expected_type != stat.S_IFDIR:
                raise ValueError("cannot read listed text file")
            return None
        raw = os.readlink(path) if link else _regular_bytes(path, before)
    except (FileNotFoundError, NotADirectoryError):
        if not tracked:
            return None
        raise ValueError("cannot read listed text file") from None
    except OSError:
        raise ValueError("cannot read listed text file") from None
    if any(part.startswith(("aegis-mutant-", "aegis-mutants-")) for part in path.relative_to(root).parts):
        raise ValueError("mutation scratch present in repository")
    if link:
        return raw, True
    if encoding is None:
        encoding = "utf-8-sig"
        if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
            encoding = "utf-32"
        elif raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            encoding = "utf-16"
    try:
        source = raw.decode(encoding)
    except UnicodeDecodeError:
        raise ValueError(f"cannot decode tracked text file: {path.relative_to(root).as_posix()}") from None
    if "\x00" in source:
        raise ValueError(f"cannot decode tracked text file: {path.relative_to(root).as_posix()}")
    return source.replace("\r\n", "\n").replace("\r", "\n"), False


def file_counts(path, root, words, ordinary=(), history=(), patterns=None, *, content=None):
    rel = path.relative_to(root).as_posix()
    content = _tracked_text(path, root) if content is None else content
    if content is None:
        return dict.fromkeys(words, 0)
    return _content_counts(rel, path.suffix, content, words, ordinary, history, patterns)


def _content_counts(rel, suffix, content, words, ordinary, history, patterns, *, tree=None, policy=None):
    patterns = DEFAULT_ENGLISH_PATTERNS if patterns is None else patterns
    source, link = content
    if link:
        return _filtered_counts([rel, source], words, patterns)
    if rel == "tests/contract/test_legacy_ratchet.py":
        tree = ast.parse(source) if tree is None else tree
        source = _without_word_list(source, tree)
    lines, records = _mask_history(source, rel, history)
    texts = lines
    if suffix == ".py":
        if tree is None or any(entry["file"] == rel for entry in history):
            masked = "\n".join(lines)
            if tree is not None and masked != source:
                raise ValueError("historical text masks cannot apply to parsed Python source")
            source = masked
        texts = _python_texts(source, tree)
    counts = _filtered_counts(texts, words, patterns)
    if suffix in (".json", ".jsonl"):
        if suffix == ".json":
            masked = "\n".join(lines)
            values = [policy if policy is not None and masked == source else json.loads(masked)]
        else:
            values = [records[index] if index in records else json.loads(line)
                      for index, line in enumerate(lines) if line.strip()]
        decoded = _filtered_counts([text for value in values for text in _json_texts(value)], words, patterns)
        counts = {word: max(counts[word], decoded[word]) for word in words}
    names = _filtered_counts([rel], words, patterns)
    counts = {word: counts[word] + names[word] for word in words}
    for entry in ordinary:
        if entry["file"] != rel or lines.count(entry["text"]) <= entry["occurrence"]:
            continue
        expected = {key: value for key, value in _filtered_counts([entry["text"]], REQUIRED_WORDS, patterns).items() if value}
        assert expected == entry["counts"], f"English exemption changed: {rel}"
        for word, count in expected.items():
            if word in counts:
                counts[word] -= count
                assert counts[word] >= 0, f"English exemption exceeds decoded count: {rel}"
    return counts


def _policy_text():
    return _tracked_text(RECORD, REPO, expected_type=stat.S_IFREG, encoding="utf-8")


def _data():
    source, _ = _policy_text()
    return json.loads(source)


def check_exclusion_keys(data):
    assert set(data["exempt_files"]) <= EXEMPT_FILE_KEYS, "whole-file exemptions grew"
    assert set(data["ordinary_patterns"]) <= DEFAULT_ENGLISH_PATTERNS, "English patterns grew"
    ordinary = [_ordinary_key(entry) for entry in data["ordinary_english"]]
    assert len(ordinary) == len(set(ordinary)) and set(ordinary) <= ORDINARY_ENTRY_KEYS, "English entries grew"
    assert set(data["deferred"]) <= set(DEFERRED_COUNTS), "deferred keys grew"
    for rel, entry in data["deferred"].items():
        assert set(entry["counts"]) == set(REQUIRED_WORDS)
        assert all(entry["counts"][word] <= maximum for word, maximum in zip(REQUIRED_WORDS, DEFERRED_COUNTS[rel])), f"deferred counts grew: {rel}"
    files = [entry["file"] for entry in data["historical_sections"]]
    assert len(files) == len(set(files))
    assert set(files) <= {"CHANGELOG.md", "docs/why-aegis.md", "governance/debrief_queue.jsonl"}
    for entry in data["historical_sections"]:
        assert set(entry.get("record_ids", ())) <= HISTORICAL_RECORD_IDS, "historical ids grew"
        if entry["file"] == "docs/why-aegis.md":
            assert set(entry) <= {"file", "start", "end", "reason"}
            assert (entry["start"], entry["end"]) == ("## Appendix B: Re-deriving the numbers", "## Planned, not shipped")
        elif entry["file"] == "CHANGELOG.md":
            assert set(entry) <= {"file", "release_headings", "reason"}
            assert {hashlib.sha256(heading.encode()).hexdigest() for heading in entry["release_headings"]} <= RELEASE_HEADING_KEYS, "release headings grew"
            assert len(entry["release_headings"]) == len(set(entry["release_headings"]))
        else:
            assert set(entry) <= {"file", "record_ids", "reason"}
            assert len(entry["record_ids"]) == len(set(entry["record_ids"]))
    files = [entry["file"] for entry in data["documented_removals"]]
    assert len(files) == len(set(files)) and set(files) <= {"CHANGELOG.md"}
    assert all(set(entry) <= {"file", "lines", "reason"} and len(entry["lines"]) == len(set(entry["lines"])) for entry in data["documented_removals"])
    assert {hashlib.sha256(line.encode()).hexdigest() for entry in data["documented_removals"] for line in entry["lines"]} <= DOCUMENTED_REMOVAL_KEYS, "documented removals grew"



def word_parts(text):
    # Decode language literals in their parser; a literal path separator never
    # consumes the first letter of the next component.
    text = text.replace("\\", " ")
    parts = [part.lower() for part in _PARTS.findall(text)]
    brand = REQUIRED_WORDS[0]
    return [piece for part in parts for piece in
            ((brand, part[len(brand):]) if part.startswith(brand) and part != brand else (part,))]


def _word_counts(texts, words):
    parts = Counter(part for text in texts for part in word_parts(text))
    return {word: parts[word] + parts[word + "s"] for word in words}


def repository_files(root):
    """Git's tracked and nonignored new files, including hidden configuration.

    Git's deleted-file view excludes pre-listing deletions. Preserve membership
    thereafter without a racy stat/filter pass; tracked disappearance refuses.
    """
    listed = {}
    deleted = subprocess.run(
        ["git", "ls-files", "--deleted", "-z"], cwd=root, check=True, stdout=subprocess.PIPE,
    )
    absent = set(deleted.stdout.decode("utf-8").split("\0"))
    others = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=root, check=True, stdout=subprocess.PIPE,
    )
    listed.update({root / name: (False, None) for name in others.stdout.decode("utf-8").split("\0") if name})
    cached = subprocess.run(
        ["git", "ls-files", "--cached", "--stage", "-z"], cwd=root, check=True, stdout=subprocess.PIPE,
    )
    types = {"100644": stat.S_IFREG, "100755": stat.S_IFREG, "120000": stat.S_IFLNK, "160000": stat.S_IFDIR}
    for entry in cached.stdout.decode("utf-8").split("\0"):
        if not entry:
            continue
        try:
            metadata, name = entry.split("\t", 1)
            mode, _, stage = metadata.split()
            expected_type = types[mode]
            if stage != "0":
                raise ValueError
        except (ValueError, KeyError):
            raise ValueError("cannot list repository files") from None
        if name not in absent:
            listed[root / name] = (True, expected_type)
    return dict(sorted(listed.items()))


def _without_word_list(text, tree):
    lines = text.splitlines(keepends=True)
    node = next(n for n in tree.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "REQUIRED_WORDS" for t in n.targets))
    tree.body.remove(node)
    lines[node.lineno - 1:node.end_lineno] = ["\n"] * (node.end_lineno - node.lineno + 1)
    return "".join(lines)


def _python_texts(source, tree):
    if tree is None:
        # Preserve the standalone counter's handling of supplied surrogate bytes.
        source = source.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        tree = ast.parse(source)

    class FoldText(ast.NodeTransformer):
        def visit_BinOp(self, node):
            node = self.generic_visit(node)
            if (isinstance(node.op, ast.Add) and isinstance(node.left, ast.Constant)
                    and isinstance(node.right, ast.Constant) and isinstance(node.left.value, (str, bytes))
                    and type(node.left.value) is type(node.right.value)):
                return ast.copy_location(ast.Constant(value=node.left.value + node.right.value), node)
            return node

    tree = FoldText().visit(tree)
    texts = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            texts.append(node.value if isinstance(node.value, str) else node.value.decode("utf-8", "surrogateescape"))
        elif isinstance(node, ast.Name):
            texts.append(node.id)
        elif isinstance(node, ast.Attribute):
            texts.append(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            texts.append(node.name)
        elif isinstance(node, ast.arg):
            texts.append(node.arg)
        elif isinstance(node, ast.keyword) and node.arg:
            texts.append(node.arg)
        elif isinstance(node, ast.alias):
            texts.extend([node.name, node.asname or ""])
        elif isinstance(node, ast.ImportFrom):
            texts.append(node.module or "")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            texts.extend(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            texts.append(node.name)
    texts.extend(token.string for token in tokenize.generate_tokens(io.StringIO(source).readline)
                 if token.type == tokenize.COMMENT)
    return texts


def _json_texts(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for key, item in value.items() for text in [key, *_json_texts(item)]]
    if isinstance(value, list):
        return [text for item in value for text in _json_texts(item)]
    return []


def _count_python_rows(tree, total):
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            total[ZERO_ROWS[0]] += sum(name.startswith(REQUIRED_WORDS[0] + "_") for name in names)
        if isinstance(node, ast.ClassDef):
            total[ZERO_ROWS[1]] += node.name.startswith(REQUIRED_WORDS[0].capitalize())
        elif isinstance(node, ast.Assign):
            total[ZERO_ROWS[1]] += sum(isinstance(t, ast.Name) and t.id.startswith(REQUIRED_WORDS[0].capitalize())
                                     for t in node.targets)


def _defer_count_failure(failures, phase, error):
    if phase not in failures:
        # Keep the refusal without retaining the counting frames or their source.
        if isinstance(error, json.JSONDecodeError):
            # The message and coordinates are already recorded on the exception.
            error.doc = ""
        error.__context__ = None
        failures[phase] = error.with_traceback(None)


def _listed_counts(rel, suffix, content, data, history, total, failures, *, policy=None):
    if content is None or "vocabulary" in failures:
        return None
    source, link = content
    exempt = rel in data.get("exempt_files", {}) or any(
        fnmatch.fnmatchcase(rel, pattern) for pattern in data.get("exempt_patterns", {})
    )
    tree = None
    if suffix == ".py" and not link:
        try:
            tree = ast.parse(source)
        except Exception as error:
            _defer_count_failure(failures, "structural" if exempt else "vocabulary", error)
            return None
    if tree is not None and "structural" not in failures:
        try:
            _count_python_rows(tree, total)
        except Exception as error:
            _defer_count_failure(failures, "structural", error)
    if exempt:
        return None
    try:
        return _content_counts(rel, suffix, content, REQUIRED_WORDS, data.get("ordinary_english", ()),
                               history, data.get("ordinary_patterns"), tree=tree, policy=policy)
    except Exception as error:
        _defer_count_failure(failures, "vocabulary", error)
        return None


def tree_counts(data=None, root=None):
    root = REPO if root is None else root
    if data is None:
        return _scan_policy(root)[1]
    return _tree_counts(data, root)


def _scan_policy(root, *, check=False):
    policy_path = root / RECORD.relative_to(REPO) if root.resolve() == REPO.resolve() else RECORD
    try:
        observed = {policy_path: _policy_text()}
    except ValueError as error:
        error.__context__ = None
        policy_error = error.with_traceback(None)
    else:
        data = json.loads(observed[policy_path][0])
        if check:
            check_exclusion_keys(data)
        return data, _tree_counts(data, root, observed=observed)

    # Validate the listed prefix before raising the held policy read error.
    for path, membership in repository_files(root).items():
        if path == policy_path:
            break
        _tracked_text(path, root, *membership)
    raise policy_error


def _tree_counts(data, root, *, observed=None):
    total = dict.fromkeys((*REQUIRED_WORDS, *ZERO_ROWS), 0)
    deferred = {rel: dict.fromkeys(REQUIRED_WORDS, 0) for rel in data.get("deferred", {})}
    files = {}
    history = [*data.get("historical_sections", ()), *data.get("documented_removals", ())]
    observed = {} if observed is None else observed
    failures = {}
    for path, membership in repository_files(root).items():
        content = observed.pop(path, None)
        is_policy = content is not None
        if is_policy:
            if membership[1] not in (None, stat.S_IFREG):
                raise ValueError("cannot read listed text file")
        else:
            content = _tracked_text(path, root, *membership)
        rel = path.relative_to(root).as_posix()
        counts = _listed_counts(rel, path.suffix, content, data, history, total, failures,
                                policy=data if is_policy else None)
        del content
        if counts is None:
            continue
        if rel in data.get("deferred", {}):
            deferred[rel] = counts
        else:
            files[rel] = counts
            for word, count in counts.items():
                total[word] += count
    # The original passes refused all listed read errors before vocabulary errors,
    # then checked structural rows. Each delayed refusal is the first in its pass.
    for phase in ("vocabulary", "structural"):
        if phase in failures:
            raise failures[phase]
    total[SNAPSHOT_ROW] = sum(sum(counts.values()) for rel, counts in files.items()
                              if rel in ("tests/contract/cli_tree.json", "tests/contract/mcp_tools.json"))
    total[ZERO_ROWS[2]] = sum(total[word] for word in (REQUIRED_WORDS[6], REQUIRED_WORDS[10], REQUIRED_WORDS[11]))
    return total, deferred, files


def current_counts(words):
    counts, _, _ = tree_counts()
    return {word: counts[word] for word in words}


def lowered(record, current):
    rose = {row: (record.get(row, 0), value) for row, value in current.items() if value > record.get(row, 0)}
    if rose:
        raise ValueError(f"refusing to raise records: {rose}")
    return {row: current.get(row, 0) for row in record}



def test_evidence_exemptions_record_paths_and_reasons():
    data = _data()
    check_exclusion_keys(data)
    assert all(reason and (REPO / rel).is_file() for rel, reason in data["exempt_files"].items())
    assert "HISTORY_DIGESTS" not in globals()
    assert all("line" not in entry and entry["occurrence"] >= 0 for entry in data["ordinary_english"])


@pytest.mark.parametrize("category", ["exempt_files", "deferred"])
def test_exclusion_keys_can_only_shrink(category):
    data = _data()
    data[category] = {}
    check_exclusion_keys(data)
    data[category]["new-unreviewed-file.txt"] = {}
    with pytest.raises(AssertionError, match="grew"):
        check_exclusion_keys(data)


def test_exemption_rules_and_deferred_counts_cannot_grow_in_json():
    for mutation in ("pattern", "entry", "count"):
        data = _data()
        if mutation == "pattern":
            data["ordinary_patterns"].append("new phrase")
        elif mutation == "entry":
            data["ordinary_english"].append(dict(file="new.py", text=REQUIRED_WORDS[0], occurrence=0, counts={REQUIRED_WORDS[0]: 1}, reason="Unreviewed."))
        else:
            rel = next(iter(data["deferred"]))
            data["deferred"][rel]["counts"][REQUIRED_WORDS[0]] += 1
        with pytest.raises(AssertionError, match="grew"):
            check_exclusion_keys(data)


@pytest.mark.parametrize("mutation", ["section", "duplicate-history", "duplicate-note", "duplicate-English"])
def test_exemption_scopes_and_multiplicity_cannot_grow(mutation):
    data = _data()
    if mutation == "section":
        data["historical_sections"][0]["start"] = "# Whole document"
    elif mutation == "duplicate-history":
        data["historical_sections"].append(data["historical_sections"][-1])
    elif mutation == "duplicate-note":
        data["documented_removals"].append(data["documented_removals"][0])
    else:
        data["ordinary_english"].append(data["ordinary_english"][0])
    with pytest.raises(AssertionError):
        check_exclusion_keys(data)


def test_unrelated_breaking_lines_are_counted_without_an_exemption(tmp_path):
    data = _data()
    path = tmp_path / "CHANGELOG.md"
    source = (REPO / path.name).read_text(encoding="utf-8")
    source = source.replace("## [Unreleased]\n", "## [Unreleased]\n\n- Breaking: unrelated.api was removed.\n", 1)
    path.write_text(source, encoding="utf-8")
    assert not any(file_counts(path, tmp_path, REQUIRED_WORDS, data["ordinary_english"], [*data["historical_sections"], *data["documented_removals"]], data["ordinary_patterns"]).values())


def test_documented_removals_contain_required_words_only():
    data = _data()
    source = (REPO / "CHANGELOG.md").read_text(encoding="utf-8").split("## [4.5.0]", 1)[0]
    for entry in data["documented_removals"]:
        for line in entry["lines"]:
            assert line in source.splitlines() and line.startswith("- Breaking:")
            assert any(_word_counts([line], REQUIRED_WORDS).values())


def test_section_history_and_new_audit_ids(tmp_path):
    word = REQUIRED_WORDS[0]
    path = tmp_path / "notes.md"
    history = [dict(file=path.name, start="## History", end="## Current")]
    path.write_text("## History\n" + word + "\n" + word + "\n## Current\n")
    assert file_counts(path, tmp_path, (word,), history=history)[word] == 0
    path.write_text(path.read_text() + word)
    assert file_counts(path, tmp_path, (word,), history=history)[word] == 1
    path = tmp_path / "queue.jsonl"
    history = [dict(file=path.name, record_ids=["old"])]
    old = json.dumps(dict(id="old", text=word)) + "\n"
    path.write_text(old)
    assert file_counts(path, tmp_path, (word,), history=history)[word] == 0
    path.write_text(old + json.dumps(dict(id="new", text=word)) + "\n")
    assert file_counts(path, tmp_path, (word,), history=history)[word] == 1
    path.write_text(old + old)
    assert file_counts(path, tmp_path, (word,), history=history)[word] == 1


def test_exact_text_exemptions_do_not_cover_edited_lines(tmp_path):
    word = REQUIRED_WORDS[1]
    path = tmp_path / "notes.txt"
    text = "one " + word
    entry = dict(file=path.name, text=text, occurrence=0, counts={word: 1})
    path.write_text("\n" + text)
    assert file_counts(path, tmp_path, (word,), ordinary=[entry])[word] == 0
    path.write_text("\n" + text + " " + REQUIRED_WORDS[0])
    assert file_counts(path, tmp_path, REQUIRED_WORDS, ordinary=[entry])[REQUIRED_WORDS[0]] == 1


def test_the_owner_exceptions_cover_only_their_lines(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    data = _data()
    entries = data["ordinary_english"]
    patterns = data["ordinary_patterns"]
    layout_rel = "aegis_core/workspace/layout.py"
    reuse_rel = "REUSE.toml"
    layout_entries = [entry for entry in entries if entry["file"] == layout_rel]
    reuse_entries = [entry for entry in entries if entry["file"] == reuse_rel]
    assert len(layout_entries) == 2
    assert len(reuse_entries) == 2

    brand = REQUIRED_WORDS[0]
    line30 = next(entry["text"] for entry in layout_entries if entry["counts"] == {brand: 2})
    line228 = next(entry["text"] for entry in layout_entries if entry["counts"] == {brand: 1})
    line12 = next(entry["text"] for entry in reuse_entries if entry["counts"] == {REQUIRED_WORDS[3]: 1})
    line1179 = next(entry["text"] for entry in reuse_entries if entry["counts"] == {REQUIRED_WORDS[1]: 1})

    layout_source = (REPO / layout_rel).read_text(encoding="utf-8")
    reuse_source = (REPO / reuse_rel).read_text(encoding="utf-8")
    layout_copy = tmp_path / layout_rel
    layout_copy.parent.mkdir(parents=True, exist_ok=True)
    layout_copy.write_text(layout_source, encoding="utf-8")
    reuse_copy = tmp_path / reuse_rel
    reuse_copy.write_text(reuse_source, encoding="utf-8")

    def nonzero(path):
        counts = file_counts(path, tmp_path, REQUIRED_WORDS, ordinary=entries, patterns=patterns)
        return {word: count for word, count in counts.items() if count}

    assert nonzero(layout_copy) == {}
    assert nonzero(reuse_copy) == {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(nonzero, (layout_copy, reuse_copy))) == [{}, {}]

    layout_copy.write_text(layout_source + line30 + "\n", encoding="utf-8")
    assert nonzero(layout_copy) == {brand: 2}
    layout_copy.write_text(layout_source + "# " + brand + "\n", encoding="utf-8")
    assert nonzero(layout_copy) == {brand: 1}
    layout_copy.write_text(layout_source.replace(line30, line30 + "  # " + brand, 1), encoding="utf-8")
    assert nonzero(layout_copy) == {brand: 3}
    layout_copy.write_text(layout_source.replace(line228, line228 + "\n" + line228, 1), encoding="utf-8")
    assert nonzero(layout_copy) == {brand: 1}
    layout_copy.write_text(layout_source.replace(line228, line228 + "  # note", 1), encoding="utf-8")
    assert nonzero(layout_copy) == {brand: 1}
    layout_copy.write_text(layout_source, encoding="utf-8")
    assert nonzero(layout_copy) == {}

    reuse_copy.write_text(reuse_source + line12 + "\n", encoding="utf-8")
    assert nonzero(reuse_copy) == {REQUIRED_WORDS[3]: 1}
    reuse_copy.write_text(reuse_source + line1179 + "\n", encoding="utf-8")
    assert nonzero(reuse_copy) == {REQUIRED_WORDS[1]: 1}
    reuse_copy.write_text(reuse_source.replace(line12, line12 + " # note", 1), encoding="utf-8")
    assert nonzero(reuse_copy) == {REQUIRED_WORDS[3]: 1}
    reuse_copy.write_text(reuse_source.replace(line1179, line1179 + " # note", 1), encoding="utf-8")
    assert nonzero(reuse_copy) == {REQUIRED_WORDS[1]: 1}
    reuse_copy.write_text(reuse_source + "# " + brand + "\n", encoding="utf-8")
    assert nonzero(reuse_copy) == {brand: 1}
    reuse_copy.write_text(reuse_source, encoding="utf-8")
    assert nonzero(reuse_copy) == {}



def test_the_record_keeps_every_required_row():
    data = _data()
    assert set(data["counts"]) == set((*REQUIRED_WORDS, *ZERO_ROWS, SNAPSHOT_ROW))
    assert all(value == 0 for value in data["counts"].values())
    assert "CHANGELOG.md" not in data["exempt_files"]
    assert "governance/debrief_queue.jsonl" not in data["exempt_files"]
    assert data["exempt_patterns"] == {"tests/fixtures/**": "Immutable fixture evidence; requires an owner successor pin."}
    assert all(entry["reason"] and entry["counts"] for entry in data["ordinary_english"])


@pytest.mark.parametrize("index_mode", ["100644", "100755"])
@pytest.mark.parametrize("replacement", ["symlink", "fifo"])
@pytest.mark.parametrize("surface", ["tree_counts", "file_counts"])
def test_indexed_regular_replaced_after_lstat_refuses(tmp_path, index_mode, replacement, surface):
    from tests.conftest import symlink_or_skip

    if replacement == "fifo" and (os.name != "posix" or not hasattr(os, "mkfifo")):
        pytest.skip("FIFO creation requires POSIX mkfifo")
    checkout = tmp_path / "checkout"
    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    path = checkout / "sample.py"
    path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "sample.py"], cwd=checkout, check=True)
    subprocess.run(["git", "update-index", "--chmod=" + ("+x" if index_mode == "100755" else "-x"),
                    "sample.py"], cwd=checkout, check=True)
    readable = tmp_path / "readable.py"
    readable.write_text("pass\n", encoding="utf-8")
    prepared = tmp_path / "prepared"
    if replacement == "symlink":
        symlink_or_skip(readable, prepared)
    else:
        os.mkfifo(prepared)
    # A child bounds the old FIFO hang and is killed/reaped by subprocess.run.
    script = '''
import os
from pathlib import Path
import sys
from tests.contract.test_legacy_ratchet import REQUIRED_WORDS, file_counts, tree_counts

checkout, prepared, surface = sys.argv[1:]
class SwapPath(type(Path())):
    def lstat(self):
        before = super().lstat()
        if self.name == "sample.py":
            os.replace(prepared, self)
        return before

root = SwapPath(checkout)
try:
    if surface == "tree_counts":
        tree_counts({}, root)
    else:
        file_counts(root / "sample.py", root, REQUIRED_WORDS)
except ValueError as exc:
    assert str(exc) == "cannot read listed text file", str(exc)
else:
    raise AssertionError("replacement was read instead of refused")
'''
    try:
        done = subprocess.run([sys.executable, "-c", script, str(checkout), str(prepared), surface],
                              cwd=REPO, capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        pytest.fail("regular-file read blocked on a replacement FIFO")
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("replace", [False, True], ids=["same-object", "different-object"])
def test_regular_read_without_nofollow_checks_opened_identity(tmp_path, monkeypatch, replace):
    from types import SimpleNamespace

    path, other = tmp_path / "sample.py", tmp_path / "other.py"
    path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    other.write_text("pass\n", encoding="utf-8")
    original_os, opened = os, []

    def open_file(candidate, flags):
        fd = original_os.open(other if replace else candidate, flags)
        opened.append(fd)
        return fd

    # Exercise the Windows-equivalent identity path on every host.
    monkeypatch.setattr("tests.contract.test_legacy_ratchet.os", SimpleNamespace(
        **{**vars(os), "O_NOFOLLOW": 0, "O_NONBLOCK": 0, "open": open_file},
    ))
    if replace:
        with pytest.raises(ValueError, match="^cannot read listed text file$"):
            file_counts(path, tmp_path, REQUIRED_WORDS)
    else:
        assert file_counts(path, tmp_path, REQUIRED_WORDS)[REQUIRED_WORDS[0]] == 1
    assert len(opened) == 1
    with pytest.raises(OSError) as exc:
        original_os.fstat(opened[0])
    import errno
    assert exc.value.errno == errno.EBADF


@pytest.mark.parametrize("tracked", [False, True], ids=["untracked", "tracked"])
@pytest.mark.parametrize("removal", ["file", "parent", "parent-replaced"])
def test_listing_to_read_removal_is_classified(tmp_path, monkeypatch, tracked, removal):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / "notes" / "sample.py"
    path.parent.mkdir()
    path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    if tracked:
        subprocess.run(["git", "add", "notes/sample.py"], cwd=tmp_path, check=True)
    original = repository_files
    listed_ready, resume_read = Event(), Event()

    def list_then_wait(root):
        listed = original(root)
        listed_ready.set()
        assert resume_read.wait(5), "test did not release scanner read"
        return listed

    monkeypatch.setattr("tests.contract.test_legacy_ratchet.repository_files", list_then_wait)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            scan = pool.submit(tree_counts, {}, tmp_path)
            try:
                assert listed_ready.wait(5), "scanner did not finish listing"
                path.unlink()
                if removal != "file":
                    path.parent.rmdir()
                if removal == "parent-replaced":
                    path.parent.write_text("replacement", encoding="utf-8")
            finally:
                resume_read.set()
            if tracked:
                with pytest.raises(ValueError, match="^cannot read listed text file$"):
                    scan.result(timeout=5)
            else:
                assert not any(scan.result(timeout=5)[0].values())
    finally:
        monkeypatch.setattr("tests.contract.test_legacy_ratchet.repository_files", original)
    if removal == "parent-replaced":
        path.parent.unlink()
    path.parent.mkdir(exist_ok=True)
    path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 1


@pytest.mark.parametrize("tracked", [False, True], ids=["untracked", "tracked"])
@pytest.mark.parametrize("original_type,replacement", [
    ("regular", "directory"), ("regular", "symlink"), ("regular", "fifo"),
    ("symlink", "regular"), ("symlink", "directory"), ("symlink", "fifo"),
])
def test_listed_file_type_replacement_is_classified(tmp_path, monkeypatch, tracked, original_type, replacement):
    from tests.conftest import symlink_or_skip

    if replacement == "fifo" and (os.name != "posix" or not hasattr(os, "mkfifo")):
        pytest.skip("FIFO creation requires POSIX mkfifo")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / "sample.py"
    if original_type == "symlink":
        symlink_or_skip(REQUIRED_WORDS[0], path)
    else:
        path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    if tracked:
        subprocess.run(["git", "add", "sample.py"], cwd=tmp_path, check=True)
    original = repository_files

    def list_then_replace(root):
        listed = original(root)
        path.unlink()
        if replacement == "directory":
            path.mkdir()
        elif replacement == "regular":
            path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
        elif replacement == "symlink":
            symlink_or_skip("missing-target", path)
        else:
            os.mkfifo(path)
        return listed

    monkeypatch.setattr("tests.contract.test_legacy_ratchet.repository_files", list_then_replace)
    try:
        if tracked:
            with pytest.raises(ValueError, match="^cannot read listed text file$"):
                tree_counts({}, tmp_path)
        else:
            assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == (1 if replacement == "regular" else 0)
    finally:
        monkeypatch.setattr("tests.contract.test_legacy_ratchet.repository_files", original)
    if replacement == "directory":
        path.rmdir()
    else:
        path.unlink()
    if original_type == "symlink":
        symlink_or_skip(REQUIRED_WORDS[0], path)
    else:
        path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 1


def test_indexed_directory_entry_is_not_read_as_source(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "submodule").mkdir()
    subprocess.run(["git", "update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",submodule"],
                   cwd=tmp_path, check=True)
    counts, _, files = tree_counts({}, tmp_path)
    assert not any(counts.values())
    assert "submodule" not in files


def test_unmerged_index_refuses_with_fixed_listing_message(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "sample.py").write_text("LABEL = 0\n", encoding="utf-8")
    blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=tmp_path,
                          input=b"LABEL = 0\n", check=True, stdout=subprocess.PIPE).stdout.strip()
    subprocess.run(["git", "update-index", "--index-info"], cwd=tmp_path, check=True,
                   input=b"100644 " + blob + b" 1\tsample.py\n")
    with pytest.raises(ValueError, match="^cannot list repository files$"):
        tree_counts({}, tmp_path)


def test_executable_index_mode_is_still_regular_source(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / "sample.py"
    path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    subprocess.run(["git", "add", "sample.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "update-index", "--chmod=+x", "sample.py"], cwd=tmp_path, check=True)
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 1


def test_python_count_and_ast_share_one_read(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / "sample.py"
    path.write_text("import " + REQUIRED_WORDS[0] + "_x\n", encoding="utf-8")
    original = _tracked_text
    reads = []

    def read_then_remove(*args, **kwargs):
        content = original(*args, **kwargs)
        reads.append(args[0])
        path.unlink()
        return content

    monkeypatch.setattr("tests.contract.test_legacy_ratchet._tracked_text", read_then_remove)
    counts, _, _ = tree_counts({}, tmp_path)
    assert reads == [path]
    assert counts[REQUIRED_WORDS[0]] == 1
    assert counts[ZERO_ROWS[0]] == 1


def test_tree_counts_reads_and_parses_each_source_once(tmp_path, monkeypatch):
    from types import SimpleNamespace

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    word = REQUIRED_WORDS[0]
    own_path = "tests/contract/test_legacy_ratchet.py"
    queue_path = "governance/debrief_queue.jsonl"
    exempt_path = "exempt.py"
    historical = json.dumps(dict(id="old", text=word))
    current = json.dumps(dict(id="new", text=word))
    sources = {
        own_path: f"REQUIRED_WORDS = ({word!r},)\nimport {word}_one\n",
        exempt_path: f"class {word.capitalize()}Example: pass\n",
        "sample.py": f"import {word}_two\n",
        queue_path: f"{historical}\n{current}\n",
    }
    for rel, source in sources.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    subprocess.run(["git", "add", own_path, exempt_path], cwd=tmp_path, check=True)
    replacement = tmp_path / ".git" / "replacement.py"
    replacement.write_text("pass\n", encoding="utf-8")

    reads, python_parses, json_parses = Counter(), [], []
    original_read, original_parse, original_loads = _tracked_text, ast.parse, json.loads

    def read_then_replace(path, *args, **kwargs):
        content = original_read(path, *args, **kwargs)
        reads[path.relative_to(tmp_path).as_posix()] += 1
        if path == tmp_path / "sample.py" and replacement.exists():
            replacement.replace(path)
        return content

    def parse(source, *args, **kwargs):
        python_parses.append(source)
        return original_parse(source, *args, **kwargs)

    def loads(source):
        json_parses.append(source)
        return original_loads(source)

    monkeypatch.setattr("tests.contract.test_legacy_ratchet._tracked_text", read_then_replace)
    monkeypatch.setattr("tests.contract.test_legacy_ratchet.ast", SimpleNamespace(**{**vars(ast), "parse": parse}))
    monkeypatch.setattr("tests.contract.test_legacy_ratchet.json", SimpleNamespace(**{**vars(json), "loads": loads}))
    data = {"exempt_files": {exempt_path: {}}, "historical_sections": [dict(file=queue_path, record_ids=["old"])]}
    counts, _, files = tree_counts(data, tmp_path)

    assert set(files) == {own_path, "sample.py", queue_path}
    assert all(files[rel][word] == 1 for rel in files)
    assert counts[word] == 3
    assert counts[ZERO_ROWS[0]] == 2
    assert counts[ZERO_ROWS[1]] == 1
    assert reads == Counter(dict.fromkeys(sources, 1))
    assert Counter(python_parses) == Counter(sources[rel] for rel in sources if rel.endswith(".py"))
    assert json_parses == [historical, current]

    retried, _, _ = tree_counts(data, tmp_path)
    assert retried[word] == 2
    assert retried[ZERO_ROWS[0]] == 1


@pytest.mark.parametrize("name,source,error,match", [
    ("sample.py", "def broken(:\n", SyntaxError, "^invalid syntax"),
    ("sample.json", "{\n", json.JSONDecodeError, "^Expecting property name enclosed in double quotes"),
    ("sample.jsonl", "{\n", json.JSONDecodeError, "^Expecting property name enclosed in double quotes"),
])
def test_tree_counts_malformed_source_is_refused_then_retried(tmp_path, name, source, error, match):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    subprocess.run(["git", "add", name], cwd=tmp_path, check=True)
    with pytest.raises(error, match=match):
        tree_counts({}, tmp_path)
    path.write_text("{}\n", encoding="utf-8")
    assert not any(tree_counts({}, tmp_path)[0].values())


@pytest.mark.parametrize("route", ["document", "row", "historical-row"])
def test_deferred_json_releases_input(tmp_path, monkeypatch, route):
    from types import SimpleNamespace

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    if route == "document":
        path = tmp_path / "a.json"
        invalid = '{\n  "label": 1,\n  ]\n}\n'
        source = invalid
    else:
        path = tmp_path / "a.jsonl"
        invalid = '{"label": ]}'
        source = '{"id": "old"}\n' + invalid + "\n"
    data = {}
    if route == "historical-row":
        data["historical_sections"] = [dict(file=path.name, record_ids=["old"])]
    later = tmp_path / "z.txt"
    path.write_text(source, encoding="utf-8")
    later.write_text("sample\n", encoding="utf-8")
    subprocess.run(["git", "add", path.name, later.name], cwd=tmp_path, check=True)

    with pytest.raises(json.JSONDecodeError) as reference:
        json.loads(invalid)
    original_loads, original_read = json.loads, _tracked_text
    captured = []
    released = []

    def observe_loads(value):
        try:
            return original_loads(value)
        except json.JSONDecodeError as error:
            captured.append(error)
            raise

    def observe_read(candidate, *args, **kwargs):
        if candidate == later and captured:
            error = captured[-1]
            released.append((error.doc == "", error.__traceback__ is None, error.__context__ is None))
        return original_read(candidate, *args, **kwargs)

    monkeypatch.setattr("tests.contract.test_legacy_ratchet.json",
                        SimpleNamespace(**{**vars(json), "loads": observe_loads}))
    monkeypatch.setattr("tests.contract.test_legacy_ratchet._tracked_text", observe_read)
    with pytest.raises(json.JSONDecodeError) as caught:
        tree_counts(data, tmp_path)
    actual, expected = caught.value, reference.value
    assert captured == [actual]
    assert type(actual) is type(expected)
    assert (str(actual), actual.msg, actual.pos, actual.lineno, actual.colno) == (
        str(expected), expected.msg, expected.pos, expected.lineno, expected.colno,
    )
    assert released == [(True, True, True)]

    path.write_text("{}\n", encoding="utf-8")
    captured.clear()
    assert not any(tree_counts(data, tmp_path)[0].values())
    assert not captured


def test_tree_counts_preserves_refusal_precedence(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    regular = {
        "a.py": "def first(:\n",
        "b.py": "def exempt_first(:\n",
        "c.py": "def exempt_second(:\n",
        "d.json": "{\n",
        "e.json": "[\n",
        "y.txt": "\x00",
        "z.txt": "present\n",
    }
    for name, source in regular.items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    subprocess.run(["git", "add", *regular], cwd=tmp_path, check=True)
    policy = {"exempt_files": {"b.py": {}, "c.py": {}}}
    original_list = repository_files

    def list_then_remove(root):
        paths = original_list(root)
        (tmp_path / "z.txt").unlink()
        return paths

    monkeypatch.setattr("tests.contract.test_legacy_ratchet.repository_files", list_then_remove)
    try:
        with pytest.raises(ValueError, match=r"^cannot decode tracked text file: y\.txt$"):
            tree_counts(policy, tmp_path)
        (tmp_path / "y.txt").write_text("repaired\n", encoding="utf-8")
        (tmp_path / "z.txt").write_text("restored\n", encoding="utf-8")
        with pytest.raises(ValueError, match="^cannot read listed text file$"):
            tree_counts(policy, tmp_path)
    finally:
        monkeypatch.setattr("tests.contract.test_legacy_ratchet.repository_files", original_list)
    (tmp_path / "z.txt").write_text("restored\n", encoding="utf-8")
    with pytest.raises(SyntaxError, match="^invalid syntax") as first:
        tree_counts(policy, tmp_path)
    assert first.value.text.rstrip("\r\n") == regular["a.py"].rstrip("\r\n")
    (tmp_path / "a.py").write_text("pass\n", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError, match="^Expecting property name enclosed in double quotes"):
        tree_counts(policy, tmp_path)
    (tmp_path / "d.json").write_text("{}\n", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError, match="^Expecting value"):
        tree_counts(policy, tmp_path)
    (tmp_path / "e.json").write_text("[]\n", encoding="utf-8")
    for name in ("b.py", "c.py"):
        with pytest.raises(SyntaxError, match="^invalid syntax") as exempt:
            tree_counts(policy, tmp_path)
        assert exempt.value.text.rstrip("\r\n") == regular[name].rstrip("\r\n")
        (tmp_path / name).write_text("pass\n", encoding="utf-8")
    assert not any(tree_counts(policy, tmp_path)[0].values())


def test_scan_entrypoints_reuse_validated_policy_observation(tmp_path, monkeypatch):
    policy = _data()
    policy["deferred"] = {}
    policy["exempt_files"] = {RECORD.relative_to(REPO).as_posix(): "Reviewed count record."}
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    record_path = tmp_path / RECORD.relative_to(REPO)
    record_path.parent.mkdir(parents=True)
    reads = []

    class ObservedRecord(type(tmp_path)):
        def read_text(self, *args, **kwargs):
            reads.append("direct")
            return super().read_text(*args, **kwargs)

    record = ObservedRecord(record_path)
    original_read = _regular_bytes
    replacement = tmp_path / ".git" / "replacement.json"

    def read_then_replace(path, before):
        raw = original_read(path, before)
        if path == record:
            reads.append("validated")
            if replacement.exists():
                replacement.replace(record)
        return raw

    monkeypatch.setattr("tests.contract.test_legacy_ratchet.REPO", tmp_path)
    monkeypatch.setattr("tests.contract.test_legacy_ratchet.RECORD", record)
    monkeypatch.setattr("tests.contract.test_legacy_ratchet._regular_bytes", read_then_replace)
    for entrypoint in (
        lambda: tree_counts(),
        lambda: current_counts(REQUIRED_WORDS),
        test_all_counts_match_their_nonincreasing_records,
        write_record,
    ):
        record.write_text(json.dumps(policy), encoding="utf-8")
        subprocess.run(["git", "add", str(record)], cwd=tmp_path, check=True)
        replacement.write_text("{\n", encoding="utf-8")
        reads.clear()
        entrypoint()
        assert reads == ["validated"]
        if entrypoint is write_record:
            assert json.loads(record_path.read_text(encoding="utf-8")) == policy
            record.write_text("{\n", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError, match="^Expecting property name enclosed in double quotes"):
            entrypoint()
        assert reads == ["validated", "validated"]
        assert record_path.read_text(encoding="utf-8") == "{\n"


@pytest.mark.parametrize("entrypoint", ["tree_counts", "current_counts", "write_record"])
@pytest.mark.parametrize("record_state", ["symlink", "missing"])
def test_policy_read_refusal_follows_listing_order(tmp_path, monkeypatch, entrypoint, record_state):
    from tests.conftest import symlink_or_skip

    record = tmp_path / RECORD.relative_to(REPO)
    earlier = tmp_path / "docs" / "notes.md"
    later = tmp_path / "z.txt"
    policy = _data()
    policy["deferred"] = {}
    policy["exempt_files"] = {record.relative_to(tmp_path).as_posix(): "Reviewed count record."}
    encoded_policy = json.dumps(policy)

    record.parent.mkdir(parents=True)
    earlier.parent.mkdir()
    record.write_text(encoded_policy, encoding="utf-8")
    earlier.write_bytes(b"\xff")
    later.write_bytes(b"\xff")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "add", "docs", "tests", "z.txt"], cwd=tmp_path, check=True)
    record.unlink()
    if record_state == "symlink":
        target = tmp_path / ".git" / "record.json"
        target.write_text(encoded_policy, encoding="utf-8")
        symlink_or_skip(target, record)

    monkeypatch.setattr("tests.contract.test_legacy_ratchet.REPO", tmp_path)
    monkeypatch.setattr("tests.contract.test_legacy_ratchet.RECORD", record)
    scan = {
        "tree_counts": tree_counts,
        "current_counts": lambda: current_counts(REQUIRED_WORDS),
        "write_record": write_record,
    }[entrypoint]

    with pytest.raises(ValueError, match=r"^cannot decode tracked text file: docs/notes\.md$") as refused:
        scan()
    assert type(refused.value) is ValueError

    earlier.write_text("repaired\n", encoding="utf-8")
    if record_state == "missing":
        with pytest.raises(ValueError, match=r"^cannot decode tracked text file: z\.txt$"):
            scan()
        later.write_text("repaired\n", encoding="utf-8")
    with pytest.raises(ValueError, match="^cannot read listed text file$") as refused:
        scan()
    assert type(refused.value) is ValueError

    if record_state == "symlink":
        assert record.is_symlink()
        assert target.read_text(encoding="utf-8") == encoded_policy
        record.unlink()
        later.write_text("repaired\n", encoding="utf-8")
    else:
        assert not record.exists()
    record.write_text(encoded_policy, encoding="utf-8")
    scan()
    assert json.loads(record.read_text(encoding="utf-8")) == policy


@pytest.mark.parametrize("launch", ["direct", "relative", "symlink"])
def test_policy_anchor_across_launch_paths(tmp_path, launch):
    from tests.conftest import symlink_or_skip

    root = tmp_path / "checkout"
    source = Path(__file__).resolve()
    scanner = root / "tests" / "contract" / source.name
    scanner.parent.mkdir(parents=True)
    scanner.write_bytes(source.read_bytes())
    record = scanner.with_name(RECORD.name)
    policy = _data()
    policy["deferred"] = {}
    policy["exempt_files"] = {record.relative_to(root).as_posix(): "Reviewed count record."}
    record.write_text(json.dumps(policy), encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "add", "tests"], cwd=root, check=True)

    entry = scanner.relative_to(root).as_posix()
    if launch == "direct":
        command = [sys.executable, entry, "--write"]
    elif launch == "relative":
        run_as_main = 'import runpy, sys; sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name="__main__")'
        command = [sys.executable, "-c", run_as_main, entry, "--write"]
    else:
        external = tmp_path / "launch.py"
        symlink_or_skip(scanner, external)
        decoy = external.with_name(record.name)
        decoy.write_text("untouched\n", encoding="utf-8")
        command = [sys.executable, str(external), "--write"]

    done = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, done.stdout + done.stderr
    expected = json.dumps(policy, indent=2, ensure_ascii=False) + "\n"
    assert record.read_text(encoding="utf-8") == expected

    if launch == "symlink":
        assert decoy.read_text(encoding="utf-8") == "untouched\n"
        decoy.write_text(expected, encoding="utf-8")
        record.unlink()
        symlink_or_skip(decoy, record)
        refused = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=20)
        assert refused.returncode == 1
        assert refused.stderr == "cannot read listed text file\n"
        assert record.is_symlink()
        assert decoy.read_text(encoding="utf-8") == expected


def test_present_mutation_scratch_is_refused(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / "aegis-mutants-example" / "_aegis_mutant_swap.py"
    path.parent.mkdir()
    path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="^mutation scratch present in repository$"):
        tree_counts({}, tmp_path)


@pytest.mark.parametrize("tracked", [False, True], ids=["untracked", "tracked"])
@pytest.mark.parametrize("operation", ["lstat", "open", "fstat", "fdopen", "read"])
def test_scanner_io_errors_refuse_then_retry(tmp_path, monkeypatch, tracked, operation):
    import errno
    from types import SimpleNamespace

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    path = tmp_path / "sample.py"
    path.write_text("LABEL = " + repr(REQUIRED_WORDS[0]) + "\n", encoding="utf-8")
    if tracked:
        subprocess.run(["git", "add", "sample.py"], cwd=tmp_path, check=True)

    class FailingPath(type(tmp_path)):
        def lstat(self):
            if self.name == path.name and operation == "lstat":
                raise PermissionError("private diagnostic")
            return super().lstat()

    original_os, opened = os, []

    def open_file(*args, **kwargs):
        if operation == "open":
            raise PermissionError("private diagnostic")
        fd = original_os.open(*args, **kwargs)
        opened.append(fd)
        return fd

    def fstat(fd):
        if operation == "fstat":
            raise OSError("private diagnostic")
        return original_os.fstat(fd)

    def fdopen(*args, **kwargs):
        if operation == "fdopen":
            raise OSError("private diagnostic")

        return read_stream(*args, **kwargs)

    @contextmanager
    def read_stream(*args, **kwargs):
        with original_os.fdopen(*args, **kwargs) as stream:
            def refused_read():
                raise OSError("private diagnostic")
            yield SimpleNamespace(read=refused_read) if operation == "read" else stream

    monkeypatch.setattr("tests.contract.test_legacy_ratchet.os", SimpleNamespace(
        **{**vars(os), "open": open_file, "fstat": fstat, "fdopen": fdopen},
    ))
    try:
        with pytest.raises(ValueError, match="^cannot read listed text file$"):
            tree_counts({}, FailingPath(tmp_path))
    finally:
        monkeypatch.setattr("tests.contract.test_legacy_ratchet.os", original_os)
    assert len(opened) == (0 if operation in ("lstat", "open") else 1)
    for fd in opened:
        with pytest.raises(OSError) as exc:
            original_os.fstat(fd)
        assert exc.value.errno == errno.EBADF
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 1


@pytest.mark.parametrize("tracked", [False, True], ids=["untracked", "tracked"])
@pytest.mark.parametrize("failure", ["vanished", "permission"])
def test_symlink_read_failure_is_classified_then_retried(tmp_path, monkeypatch, tracked, failure):
    from types import SimpleNamespace
    from tests.conftest import symlink_or_skip

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    link = tmp_path / "sample.link"
    symlink_or_skip(REQUIRED_WORDS[0], link)
    if tracked:
        subprocess.run(["git", "add", "sample.link"], cwd=tmp_path, check=True)
    real_os = os
    real_readlink = os.readlink

    def refused_readlink(path):
        if failure == "permission":
            raise PermissionError("private diagnostic")
        link.unlink()
        return real_readlink(path)

    os_api = SimpleNamespace(**{**vars(os), "readlink": refused_readlink})
    monkeypatch.setattr("tests.contract.test_legacy_ratchet.os", os_api)
    try:
        if tracked or failure == "permission":
            with pytest.raises(ValueError, match="^cannot read listed text file$"):
                tree_counts({}, tmp_path)
        else:
            assert not any(tree_counts({}, tmp_path)[0].values())
    finally:
        monkeypatch.setattr("tests.contract.test_legacy_ratchet.os", real_os)
    if failure == "vanished":
        symlink_or_skip(REQUIRED_WORDS[0], link)
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 1


def test_all_counts_match_their_nonincreasing_records():
    data, (counts, deferred, files) = _scan_policy(REPO)
    offenders = {rel: {k: v for k, v in count.items() if v} for rel, count in files.items() if any(count.values())}
    assert counts == data["counts"], offenders
    assert deferred == {rel: entry["counts"] for rel, entry in data["deferred"].items()}


def test_repository_rules_load_after_file_renames():
    from aegis_core.rules import load_rules

    assert load_rules(REPO).errors == ()


def test_the_tree_counter_covers_comments_docs_root_config_and_names(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for folder in ("tools", "tests", "docs", ".aegis", "skills", "governance"):
        target = tmp_path / folder / "sample.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(REQUIRED_WORDS[0], encoding="utf-8")
    (tmp_path / "settings.ini").write_text(REQUIRED_WORDS[0], encoding="utf-8")
    package = tmp_path / "aegis_core"
    package.mkdir()
    (package / (REQUIRED_WORDS[0] + ".py")).write_text(
        '"""' + REQUIRED_WORDS[0] + '"""\n# ' + REQUIRED_WORDS[0] + '\n', encoding="utf-8",
    )
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 10


def test_plural_camel_case_names_and_substrings():
    word = REQUIRED_WORDS[1]
    assert _word_counts([word + " " + word + "s " + word.capitalize() + "Registry cancel firewall"], (word,)) == {word: 3}


def test_escaped_line_breaks_do_not_hide_string_vocabulary(tmp_path):
    word = REQUIRED_WORDS[0]
    path = tmp_path / "sample.py"
    path.write_text("LABEL = " + repr("\n" + word + "\t" + word), encoding="utf-8")
    assert file_counts(path, tmp_path, (word,)) == {word: 2}


def test_brand_prefix_in_compound_file_and_symbol_names_is_counted():
    word = REQUIRED_WORDS[0]
    assert _word_counts(["test_" + word + "yaml.py"], (word,)) == {word: 1}


@pytest.mark.parametrize("encoding", ["adjacent", "escaped"])
def test_decoded_python_literals_cannot_hide_vocabulary(tmp_path, encoding):
    word = REQUIRED_WORDS[0]
    literal = ('"' + word[:2] + '" "' + word[2:] + '"' if encoding == "adjacent"
               else '"\\x' + format(ord(word[0]), '02x') + word[1:] + '"')
    path = tmp_path / "sample.py"
    path.write_text("LABEL = " + literal + "\n", encoding="utf-8")
    assert file_counts(path, tmp_path, (word,))[word] == 1


def test_an_undecodable_tracked_file_is_refused_with_a_stable_message(tmp_path):
    word = REQUIRED_WORDS[0]
    path = tmp_path / "sample.sh"
    path.write_bytes(b"printf " + word.encode() + b"\n# \xff\n")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "add", "sample.sh"], cwd=tmp_path, check=True)
    with pytest.raises(ValueError, match="^cannot decode tracked text file: sample.sh$"):
        tree_counts({}, tmp_path)


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16", "utf-32", "utf-16-be", "utf-32-be"])
def test_bom_encoded_tracked_markdown_is_counted(tmp_path, encoding):
    import codecs

    path = tmp_path / "docs/notes.md"
    path.parent.mkdir()
    raw = (REQUIRED_WORDS[0] + "\n").encode(encoding)
    if encoding == "utf-16-be":
        raw = codecs.BOM_UTF16_BE + raw
    elif encoding == "utf-32-be":
        raw = codecs.BOM_UTF32_BE + raw
    path.write_bytes(raw)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "add", "docs/notes.md"], cwd=tmp_path, check=True)
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 1


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_bomless_unicode_tracked_markdown_is_refused(tmp_path, encoding):
    path = tmp_path / "docs/notes.md"
    path.parent.mkdir()
    path.write_bytes((REQUIRED_WORDS[0] + "\n").encode(encoding))
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "add", "docs/notes.md"], cwd=tmp_path, check=True)
    with pytest.raises(ValueError, match="^cannot decode tracked text file: docs/notes.md$"):
        tree_counts({}, tmp_path)


def test_documented_removals_still_pass_when_unreleased_becomes_a_release(tmp_path):
    data = _data()
    source = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    path = tmp_path / "CHANGELOG.md"
    path.write_text(source.replace("## [Unreleased]", "## [5.0.0] - 2026-12-01", 1), encoding="utf-8")
    assert not any(file_counts(path, tmp_path, REQUIRED_WORDS,
                              history=[*data["historical_sections"], *data["documented_removals"]]).values())


def test_symlink_target_text_is_counted_without_following_it(tmp_path):
    from tests.conftest import symlink_or_skip

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    link = tmp_path / "legacy-dir"
    symlink_or_skip("." + REQUIRED_WORDS[0], link, target_is_directory=True)
    subprocess.run(["git", "add", "legacy-dir"], cwd=tmp_path, check=True)
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 1
    assert not link.exists()


def test_timing_phrases_are_location_independent(tmp_path):
    path = tmp_path / "timing.py"
    phrase = REQUIRED_WORDS[4] + "_clock"
    path.write_text("\n" * 20 + phrase + " = 0\n")
    assert file_counts(path, tmp_path, REQUIRED_WORDS)[REQUIRED_WORDS[4]] == 0


def test_a_new_release_section_is_not_implicitly_historical(tmp_path):
    path = tmp_path / "CHANGELOG.md"
    word = REQUIRED_WORDS[0]
    path.write_text("## [Unreleased]\n\n## [5.0.0]\n" + word + "\n\n## [4.5.0] - 2026-11-02\n" + word, encoding="utf-8")
    assert file_counts(path, tmp_path, (word,), history=_data()["historical_sections"])[word] == 1


@pytest.mark.parametrize("word_index,plural,prefix", [(19, "", "aws"), (6, "s", ".aegis\\rules")])
def test_backslashes_preserve_the_following_letters(word_index, plural, prefix):
    word = REQUIRED_WORDS[word_index]
    assert _word_counts([prefix + "\\" + word + plural + "\\x.md"], (word,))[word] == 1


@pytest.mark.parametrize("category", ["deferred", "exempt_files"])
@pytest.mark.parametrize("kind,row", [("import", ZERO_ROWS[0]), ("class", ZERO_ROWS[1])])
def test_zero_floors_include_deferred_and_exempt_python(tmp_path, category, kind, row):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    rel = "aegis_cli/cli.py"
    path = tmp_path / rel
    path.parent.mkdir()
    word = REQUIRED_WORDS[0]
    statement = "import " + word + "_x\n" if kind == "import" else "class " + word.capitalize() + "X: pass\n"
    path.write_text(statement, encoding="utf-8")
    assert tree_counts({category: {rel: {}}}, tmp_path)[0][row] == 1


def test_a_blank_line_in_another_file_keeps_the_tree_at_zero(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    rel = "aegis_cli/ui/table.py"
    path = tmp_path / rel
    path.parent.mkdir(parents=True)
    source = (REPO / rel).read_text(encoding="utf-8")
    path.write_text(source, encoding="utf-8")
    assert not any(tree_counts(_data(), tmp_path)[0].values())
    path.write_text("\n" + source, encoding="utf-8")
    assert not any(tree_counts(_data(), tmp_path)[0].values())


@pytest.mark.parametrize("expression", ['"{a}" + "{b}"', '("{a}" + "{b}") + ""', 'b"{a}" + b"{b}"'])
def test_constant_additions_cannot_hide_vocabulary(tmp_path, expression):
    word = REQUIRED_WORDS[0]
    path = tmp_path / "sample.py"
    path.write_text("LABEL = " + expression.format(a=word[:2], b=word[2:]) + "\n")
    assert file_counts(path, tmp_path, (word,))[word] == 1


@pytest.mark.parametrize("position", ["key", "value"])
def test_json_escapes_cannot_hide_vocabulary(tmp_path, position):
    word = REQUIRED_WORDS[0]
    encoded = "\\u" + format(ord(word[0]), "04x") + word[1:]
    path = tmp_path / "sample.json"
    path.write_text('{"' + (encoded if position == "key" else "name") + '":"' + (encoded if position == "value" else "name") + '"}')
    assert file_counts(path, tmp_path, (word,))[word] == 1


def test_writer_can_lower_but_never_raise_or_add_a_positive_record():
    assert lowered({"old": 2}, {"old": 1}) == {"old": 1}
    for current in ({"old": 3}, {"old": 2, "new": 1}):
        with pytest.raises(ValueError, match="^refusing to raise records:"):
            lowered({"old": 2}, current)


def test_removed_and_ignored_files_are_not_counted(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    target = tmp_path / "old.txt"
    target.write_text(REQUIRED_WORDS[0], encoding="utf-8")
    subprocess.run(["git", "add", "old.txt"], cwd=tmp_path, check=True)
    target.unlink()
    (tmp_path / ".gitignore").write_text("generated/\n", encoding="utf-8")
    ignored = tmp_path / "generated" / "output.txt"
    ignored.parent.mkdir()
    ignored.write_text(REQUIRED_WORDS[0], encoding="utf-8")
    assert tree_counts({}, tmp_path)[0][REQUIRED_WORDS[0]] == 0


def test_retired_type_words_are_not_normalized():
    from aegis_core.taxonomy import legacy_rule_type
    assert {word: legacy_rule_type(word) for word in REQUIRED_WORDS if legacy_rule_type(word)} == {}


def test_retired_layout_is_refused_generically(tmp_path):
    from aegis_core.errors import WorkspaceError
    from aegis_core.workspace.base import Workspace
    (tmp_path / ("." + REQUIRED_WORDS[0]) / (REQUIRED_WORDS[1] + "s")).mkdir(parents=True)
    with pytest.raises(WorkspaceError, match=r"^not a valid Aegis workspace \(missing \.aegis/rules\): "):
        Workspace.confine(tmp_path)


def test_retired_ledger_keys_are_unusable():
    from aegis_core.telemetry_engine import ledger
    for key in (REQUIRED_WORDS[1], REQUIRED_WORDS[1] + "_id", REQUIRED_WORDS[1] + "s_used"):
        value = ["trap-x"] if key.endswith("_used") else "trap-x"
        assert ledger.normalize_rows([{key: value, "signal": "tp"}]) == ([], 1)


def write_record():
    data, (counts, deferred, _) = _scan_policy(REPO, check=True)
    data["counts"] = lowered(data["counts"], counts)
    for rel, entry in data["deferred"].items():
        entry["counts"] = lowered(entry["counts"], deferred.get(rel, {}))
    RECORD.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: PYTHONPATH=. python3 tests/contract/test_legacy_ratchet.py --write")
    try:
        sys.exit(write_record())
    except ValueError as exc:
        sys.exit(str(exc))
