use kpt::ssss::{
    combine_shares, decode_text_secret, format_hex_secret, parse_share, split_secret, CombineOpts, SplitOpts,
};
use proptest::prelude::*;

struct Vector {
    name: &'static str,
    threshold: usize,
    hex: bool,
    diffusion: bool,
    expected: &'static str,
    shares: &'static [&'static str],
}

const UPSTREAM_VECTORS: &[Vector] = &[
    Vector {
        name: "deg8_hex_nodiff",
        threshold: 2,
        hex: true,
        diffusion: true,
        expected: "a5",
        shares: &["1-cd", "2-73", "3-1b"],
    },
    Vector {
        name: "deg56_hex_below_diff",
        threshold: 2,
        hex: true,
        diffusion: true,
        expected: "0123456789abcd",
        shares: &["1-0277bb59fb96af", "2-078ab91b6dd10f", "3-04de47251fec6d"],
    },
    Vector {
        name: "deg64_ascii_diff",
        threshold: 2,
        hex: false,
        diffusion: true,
        expected: "hunter2!",
        shares: &["1-7c9fb253c62856e7", "2-c718fc9e161e6271", "3-519a392559f38e08"],
    },
    Vector {
        name: "deg72_oddbytes_hex_diff",
        threshold: 3,
        hex: true,
        diffusion: true,
        expected: "010203040506070809",
        shares: &[
            "1-d7710434da28c9285f",
            "2-88ec6057a2ed13c9cc",
            "3-6de23977db97db4814",
            "4-85671b9d6d0628fe83",
        ],
    },
    Vector {
        name: "deg128_ascii_token_diff",
        threshold: 2,
        hex: false,
        diffusion: true,
        expected: "CorrectHorse",
        shares: &[
            "vault-1-e063b50d11d38cf5959146a4e2de4fd2",
            "vault-2-0aa248c1012f2d7fca271c83a1700a8d",
            "vault-3-531d1c7af17b4df9ff4ad5616015c9ba",
            "vault-4-df21b35920d66e6b754ba8cd262c80aa",
        ],
    },
    Vector {
        name: "deg160_yubikey_hex_diff",
        threshold: 2,
        hex: true,
        diffusion: true,
        expected: "00112233445566778899aabbccddeeff00112233",
        shares: &[
            "yk2-1-738b552c5b110fb329b3b3fa6ae53b7776b106c4",
            "yk2-2-8f2a08237ed9e5b3f26fbc192b40d86cb6ba1bdc",
            "yk2-3-24b53cd99d9e43b3bb2446b81423869a094310cd",
        ],
    },
    Vector {
        name: "deg256_ascii_nodiff",
        threshold: 3,
        hex: false,
        diffusion: false,
        expected: "no-diffusion-test-secret",
        shares: &[
            "1-c7d3a2d53f3a8da8f4b20edbb72b12bac55df10ed8f27e08cbd14cdb63c542f5",
            "2-705755415d4088ae8ca4d81218f1fb8525ccff26e96797adb3d73b263af9b0f3",
            "3-b784f794627a05061679fbadc6bc8f4a93f861461ce18cd60c2b04983a4e9774",
            "4-1f6ee92e36575ea2f63e0fafbe7c8c293510fddb192c90681bd13f1eb3f3b8ed",
            "5-d8bd4bfb096dd30a6ce32c106031f8e6832463bbecaa8b13a42d00a0b3449f78",
        ],
    },
    Vector {
        name: "deg264_oddbytes_hex_diff",
        threshold: 2,
        hex: true,
        diffusion: true,
        expected: "ff1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
        shares: &[
            "1-9657cc37f309ec422d4b0d028bf15c7f417193a3d41d1d401326f7e89d2836e55b",
            "2-09d67467cb0eb105a92de580f490882f9cfaf366370522fe4fe93716e45780c245",
            "3-7ca91c57dcf385c72af0420121b03be0287c2cda960d37947bac7743337d12df4d",
        ],
    },
    Vector {
        name: "deg512_oddhexlen_diff",
        threshold: 2,
        hex: true,
        diffusion: true,
        expected: "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000abc",
        shares: &[
            "1-21836b18093058060579aba95439165c1fbdafea6c9c369c3bde12bc6292af41d449088d0e70dd3ac98c8881826fab27b11b884dad9d94ececa129cfbec670f6",
            "2-937bd39002d2517b1c0b83827bb78630e73c4f26d7185a8f703e082b712867df857802dc192b5779b0e226e71c411c4c06bba4930f49d07d957b897fe94991d0",
            "3-fd2c4417fb8c565014da64649ecdf614b0bcef62be647e81b69e01a67fbe2055b59704ecebe22eb89838433a965b716a942440d96efa13f2bdcde91024333130",
        ],
    },
    Vector {
        name: "deg1024_passphrase_t5_n10",
        threshold: 5,
        hex: false,
        diffusion: true,
        expected: "alpha bravo charlie delta echo foxtrot golf hotel india juliet",
        shares: &[
            "master-01-6e234097ae31cc536d61a7931c096c90ee76822ee8c02449e69d01f73f45f7ca3516ab7f826e1d5f2c0ddf331730abc42998d645c92554fe67ef09e3227e371df5d4fef128de5c8640948d9914e0fc847aa4549e453a38f35e7bad4ed7ea06d84bbb07d8c861ce3155f41ccc4e6408ce713f2dd4c730f5b9ad1be837e0622905",
            "master-02-4329e958b380c42696eefb82fa97ef19d209f23f2266e501ce98737ff22372b0ff9829709aad815c82b439bdc1d7b079060d3ad63567a3fa9cc42a63e0cb0a923f9b8014610f5084cb4148c02edecea27c1d8ae2fd47ee88b330bc18a7f3306ac79a707feb7035e2ccff71556024f84642c332d67deef4e43e3d9f18469ab070",
            "master-03-bcc0edaa584f338cab54fab2f1ece02a981691dd8cc82140a77a34ecf803d6bc390c2e05c993b38bf6b6c69d088383ab2f0141089bc9270d4bd47e605347a874e0149f1642246042372d4d1ec42157a6557bb908bfcc1ec11a5b8269a27e93869bc51787e7c308e240accdb20d4de7cdf71d1ed86d60b8cad765d089f0be0645",
            "master-04-bff964554b2a0707ca306c81ecc684c85e75ab95af2a8dcd0f3faa34d18b79dc86405982fb85ffe02220afcac9c198790ce6e1d17b2609e95cd9a099058e66775eba2a829bc1e059fcf7031ccc62020018699254e870561bf2ea6a7a9b1e0f56d5347b216455fb352a5d4ba94529d42edd347563e0308432c9f54a475849c155",
            "master-05-ec1e93c47179cf73d8b88f61497db07e257250268783c25aaf26e66a0dc4c22bd07d4abe403903859e22754d8f068952d27b76626aafe858b9b5086a7f0f6581f7a55e10c2494eecc1eaf4914830aa180eedfa642e21bc490e8b6bef5df00b5fcd2828ac9dc0920fe5ecb3c4c0feaaec7e6330fbeb33989c17593d7d5e1938e0",
            "master-06-9909dccccff0b8ba7d5216d1f26344fd7b3c1094412a14bf14d583796c7c78a63ba1e02289ff02e3a09bd88c46c7d71c12cd422ae8a3d5d02667d20b2fa11a2ed0caf7d57edf7e09c8dcd56eaf54fa06779093ad9fe85e0449d40570ab2e7227c98f37e0549dc1a8fb2357483fc298f6608dfcd566f738c1eb973b0598013fbe",
            "master-07-9eec0d2605fc1451d6d1631a032ea3a76688b5e1e8efd8d9f7e9ccd3f791aa745da499dd111867d6e92fd53159307da4ebbbf756c6fdf8167e7433687b944f68688820ac596c39c1d80a04fe3fe4efc10582e5d8034a07e572b6bb1f9bbb970f103e6ea73cdf024199b26ea62f9c9d2ca9ef77cade1b39ef3f719f6aa3f5df5e",
            "master-08-5f48a36f83dc949f7b083f65123775872dba5173a6bae140f642b13601ff911c168384595ea57b0043182b8d7d63f7bc7463b69dab204aa40b3f91416a42f4d54b9f87d018ac962816196215c076e63b55484db0e5e6358db2a2b91423c9c3d6f6f1ecf7869ae72d68083a26820427bf4e313e6e80de84c696d8e2f109986964",
            "master-09-44984c69de3cf8d24372233cf6ba474cc5740d11916689abfb69da6615c123dba28bb8c88ccbea4ce2ac9509d34bf41aa4c35e3ac6c4973ca8a37f11d34c84c25f0c9578af32365cc279889b84df0690e7310f75eef61e1a88e2c70cddb11e8e7a0f5012cf67201746f25569d81dc608cbff7abf4d8a9768aa1a9c9b43d9ecd2",
            "master-10-19cf80e88be7d5d3b5fd53b07a93699b803728fe78862684a270c6150f706fba2e2a9fb668c9f39581a271f78efcaf16d6c7760bc19ebcace26604550800800f716c060428aefbe629bd26fcd62996dcc5a3929db4aeed48a1cd293808e4818dc85303991f607c62a6640290bd1c612f47c3fb68da73bc340b1b56ee4a5ac0b0",
        ],
    },
    Vector {
        name: "deg1024_nodiff_t10_n12",
        threshold: 10,
        hex: true,
        diffusion: false,
        expected: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        shares: &[
            "01-a6e717c2c32fe8f07e4d2075902ccb2603b8026b829eb6c2c7068be40b3cc48d53a2d7bab2fbe7fd64620e638440949a9be397d31156431f27565327f35b8a220f8b5bc616de640b55f12b38c5703c0200d67683f25525e18748aaee827003675365c10f2147da5fb87c8674dc8608a358a4fbe2fff7c5c5727319a886421591",
            "02-8277a4eee948f67376ab93e69d41fa37feae27d93eb6beaf60121356eb968f79743d9729d8a92f29e04aacaf8b0337bf56be0881c6ee1add3dcd58e268bae1eafb6d515abf930b5f9de24c5131c539d3e2d030cb7306655017e5ac0932337824a67a5374a95e8cf6325b81d869e8347e86c12a91d4a382875ba9fbb39bc6e35d",
            "03-fad9bedf2a8d1145a4f6dbe5064ebf4b042e5e3389b60d0dde5072edcb3e5f56e0b6c9db6d0b1448340269ec37b0efdb408fd2c0f7a8aee404d0f51e10e95a36d88a6a8dc51bd46be9aabf619faadf2e2e329859173bd024570106bddc7bfc7e7d437d84f9b281e5dd94b5c2a7ec3ea078f806460cd3529a47f8b3503cc17611",
            "04-158dac5069dbe05abb77422892bec72d3450419ea7169eba2e009eef4155bd52ba48bf20996fd121fea155fed5b28f26e7a3d04496cbf945a20f4a73dae61d73e6ab71c81db500f64faaab78c858c1c4b8d428a5f39fe1e7d92ff1556bfeacb6dae0e82ac302d169133a34164e93a67b293f641c5ba6ef840c65906727dfae77",
            "05-b7ec6c83cfff5e7b156795991b0bed9d06e633f98595477088162af7188ab4d1dd27a13fb8a88f216aa148ebe2b73631241b90e2267cd759a2c632d00922a9caffdb3391492f932c5dba0e76e011b5f5210af284912f07346b71bcdf20596f988627ee8851674ccf3dee0a1c5b5f846e2ffe5be52e74677fe0736e3722d146c5",
            "06-733df5db1ab33c7a1a103d9ab9598c19eadac3f36d0808a8de63838d41997faab350db6dad41a733c8a5bd8729532b57808d153f5c61782e04b0ac252776f9b6cb5bae69a799bab35f191c5e33532066a770e82bd2f533f2e9311d9c7958cd97ed1b5f73ae3c5aee8093eb493c28725e7881fc4a1ff2d925248d4121d0e386b1",
            "07-83bc1ce72f4931ae7e2635324fbf56e3eeab6bc66e2aa64116e6e5d0f138c237924beca2dc4936de1c1a96f0edefd520efe0b346471126754fcf04b17cf8e89311d96f900953ee615f685fc361babeaf84ad58ac0b182933a161d238e6acb1148d9ab3ab2a8d0d7f4fddd66fdc2c0832a40c86bbaf42020f76e456ba999f4829",
            "08-ddbae88ddc34e3e829c48a68c2785f072a16fe782157c847d3d808d72d388d7b67faa4f833da305fbe7a5475908e6099ee27740e0fb21958cb0b1caa743ee30dc86378ab05498a250d1cdaf3f76b35f2b30c1509b6f08a4f26eecfcf8c84297fb56fc9c3e91b2c15e243eef87fac7b5ceed9d9172d594221fc5438ded5a263d3",
            "09-6454b09b74e05365b906a200e12568af154ae85febc908e265d37743a78bf9a7ec33d70f9e086409089753971db41e511780470c9cd4168ffd115f8a602f255acf0d96f1fe4fad9f2d97297303478f98640c1cb3d371050e8553ea0190d74cbc94ab6ad94a526342c1aeb19d0d70decc512fee96537a514f8ba0b58a5fc21922",
            "10-a1d0ccc615477c1aeac855a686f756e1d7bf0ee4fdc36b318e2bf86adaef22b77b1a4b208fa19c705d488466078582d7a3877c8f2363c98306987fbb927aa4297d498150de50ee385e04834538686a560c0354ca95ca7d2ef0689954bf709f440e1c6487e6a3f898f3a9f850466b9abe028f6aab3bb9f8eaa749df935e5d428c",
            "11-d488d6d317125ebe125d065e2334dc0fbdbb6cebca2c713dbf7eaa2128865cf8d676ad395ea49ef3823745744ecbe635f2029b18e60782527e8e1c9ac15eba923d78abd5aee96f0e39fe10542ab17cd5b366a5d3a85117e9300540c22b49b1a0ade3bb59e3292e53a2027089f2b6977f2f83133ff18ddc87a912cef9bb08d693",
            "12-5dd7d3d467bc565932f91a5f3aacb0029746c008e2796d7df58b09331c522be5abfb0de547a5efbe2098ef71f4106401958ef2a66ec0351c80fc73570673fd683d9df38be8011db5084a969071bcd352f3d973b1b3261ffcafb01be3e5635fcc75b87b72cc01ea3acaf8d4d6f0be31e911f246f6d378adcee9f66f69381c19f4",
        ],
    },
];

fn render(bytes: &[u8], hex: bool) -> String {
    if hex {
        format_hex_secret(bytes).to_string()
    } else {
        decode_text_secret(bytes).unwrap().to_string()
    }
}

#[test]
fn upstream_ssss05_golden_vectors_match_exactly() {
    for v in UPSTREAM_VECTORS {
        let opts = CombineOpts { threshold: v.threshold, diffusion: v.diffusion };

        let (first, _) = combine_shares(&v.shares[..v.threshold], &opts)
            .unwrap_or_else(|e| panic!("{} first-t failed: {e}", v.name));
        assert_eq!(render(first.expose(), v.hex), v.expected, "{} first-t mismatch", v.name);

        let rev_tail: Vec<&str> = v.shares[v.shares.len() - v.threshold..].iter().rev().copied().collect();
        let (tail, _) = combine_shares(&rev_tail, &opts)
            .unwrap_or_else(|e| panic!("{} rev-tail failed: {e}", v.name));
        assert_eq!(render(tail.expose(), v.hex), v.expected, "{} rev-tail mismatch", v.name);

        let (all, _) = combine_shares(v.shares, &opts)
            .unwrap_or_else(|e| panic!("{} all-shares consistency failed: {e}", v.name));
        assert_eq!(render(all.expose(), v.hex), v.expected, "{} all-shares mismatch", v.name);

        let mut corrupted: Vec<String> = v.shares.iter().map(|s| (*s).to_string()).collect();
        let last = corrupted.last_mut().unwrap();
        let flipped = if last.ends_with('0') { '1' } else { '0' };
        last.pop();
        last.push(flipped);
        assert!(
            combine_shares(&corrupted, &opts).is_err(),
            "{}: corrupted extra share was not rejected",
            v.name
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn random_split_combine_roundtrip_and_tamper_detection(
        deg_idx in 1usize..=128,
        threshold in 2usize..=6,
        extra in 0usize..=4,
        diffusion in any::<bool>(),
        seed_bytes in prop::collection::vec(any::<u8>(), 1..=128),
        subset_offset in 0usize..=4,
    ) {
        let degree = deg_idx * 8;
        let byte_len = degree / 8;
        let shares_count = threshold + extra;
        let mut secret = vec![0u8; byte_len];
        let copy_len = seed_bytes.len().min(byte_len);
        secret[byte_len - copy_len..].copy_from_slice(&seed_bytes[..copy_len]);

        let generated = split_secret(&secret, &SplitOpts {
            threshold,
            shares: shares_count,
            security_bits: degree,
            token: Some("prop".into()),
            diffusion,
        }).unwrap();
        prop_assert_eq!(generated.len(), shares_count);

        let start = subset_offset % (extra + 1);
        let subset = &generated[start..start + threshold];
        let (rec, rec_deg) = combine_shares(subset, &CombineOpts { threshold, diffusion }).unwrap();
        prop_assert_eq!(rec_deg, degree);
        prop_assert_eq!(rec.expose(), secret.as_slice());

        let (rec_all, _) = combine_shares(&generated, &CombineOpts { threshold, diffusion }).unwrap();
        prop_assert_eq!(rec_all.expose(), secret.as_slice());

        let mut tampered_subset: Vec<String> = subset.iter().map(|s| s.to_string()).collect();
        let last_ch = tampered_subset[0].pop().unwrap();
        tampered_subset[0].push(if last_ch == '0' { '1' } else { '0' });
        let (wrong, _) = combine_shares(&tampered_subset, &CombineOpts { threshold, diffusion }).unwrap();
        prop_assert_ne!(wrong.expose(), secret.as_slice());

        if extra > 0 {
            let mut tampered_all: Vec<String> = generated.iter().map(|s| s.to_string()).collect();
            let c = tampered_all[shares_count - 1].pop().unwrap();
            tampered_all[shares_count - 1].push(if c == '0' { '1' } else { '0' });
            let check_opts = CombineOpts { threshold, diffusion };
            prop_assert!(combine_shares(&tampered_all, &check_opts).is_err());
        }
    }

    #[test]
    fn parse_share_never_panics_on_arbitrary_input(s in ".*") {
        let _ = parse_share(&s);
    }
}
