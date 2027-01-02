//! Upstream `firoorg/firo` golden test vectors (`sighash.json`, `bip32_tests.cpp`,
//! `base58_keys_invalid.json`) plus tampered ECDSA & BLS signature rejection tests.

use firo_rs::crypto::bip32::{ChildNumber, ExtendedPrivKey, ExtendedPubKey};
use firo_rs::crypto::bls::{BlsScheme, BlsSecretKey};
use firo_rs::crypto::keys::{EcdsaSignature, SecretKey};
use firo_rs::crypto::sighash::{SighashType, legacy_sighash};
use firo_rs::hashes::Sha256d;
use firo_rs::primitives::encoding::deserialize;
use firo_rs::primitives::{Network, ScriptBuf, Transaction};

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).unwrap() as u8;
            let lo = (p[1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

#[test]
#[allow(clippy::unreadable_literal)]
fn firo_core_sighash_json_vectors() {
    let vectors: &[(&str, &str, usize, i32, &str)] = &[
        (
            "01000000031ae5cc19e89d6dd4ad74c1834493beeeea6667b84c4b63af6fa5765a4d667435030000000865650051006a0000ffffffff11c135969c8669e14b5de28bc6238b4de36191f6a2e12b8f797f8e276252b80f01000000065365ac0063abffffffffdac1320545cc27ba824a46fd12766bdf98d28f8477da3e7f4366ee57eea594520000000001acffffffff04128e57030000000005656a65515291202f0000000000095365ac53ab655353abaf128c0100000000045353630067bd130200000000066551ab51acab5d76c7b2",
            "5352516a630063",
            1,
            255808092,
            "a4a11ca528ed65641da26615ccc24f029a08b4892f5d7e7caad67fe5251ce82f",
        ),
        (
            "0100000002e4cf7820299a68d5e4793062545b337d5a13bce85002ae05da8df465e31b9f38020000000453ab0052ffffffff13a640a6be619172a700f9e3bdf3336a9567d73abe48ea42625acc522cf040510000000004536a6363d92a432f04727c030000000000066351ac51516386a698020000000000dba992050000000006ab535165ab53e164540100000000045263ab63de3cafca",
            "63",
            0,
            485693280,
            "6378619d387e8791d32265c3b05404387a7566416e363f957041840227696429",
        ),
        (
            "010000000285f5d8f90446c86ded6434e368828407eb213615bebcd19eb36c5a6251a68080000000000800005152ac006363db86db8454d25766624c84c4f9c5a0b873340d7bf88f2d6ce30a385fc53f584ee120e30002000000066a535363ac52ffffffff044b72fb030000000003656553bed490020000000004525151521b47d4030000000003516353b74dba0200000000036551536482dadb",
            "6a6a53ab",
            0,
            -848231796,
            "e6b85d8a4d47931b1d3bf444b8ca08c616660fde5a94b6c396724215f1d8810d",
        ),
        (
            "020000000464956c3b0df42c438cd5f12adac2e6f70cca6eca2c26181b1ae9aeddff9bef5e02000000026aab9494ca2b19f2a95d2306151ab2f7956bc1c1cb46d23b7f314a0b8269b9ea83e1ca9edbe3030000000563655200513905ba8482534dbb1c697795a8d8485b26eedb782152ed4ed6c362cd2d902fb253b78bef0300000009abab51ab65516aac51ffffffffb4eb69f4cf8ca5b90b6ddd3d7f7dbf08b2fbd3c3914817d8022c5ef59d4f67b20200000001acffffffff037d6bfb0100000000056300636a5343a26504000000000452006352dd476f02000000000663536352515200000000",
            "",
            2,
            204214603,
            "354f1e4a4cd87ba48686fa166310091082df8f397658222745453c33d9d72453",
        ),
        (
            "010000000327182385038a109c50b7e72047afb93769ec8394c67c7736d8e97d9c2240d0230200000005acababac65ffffffff3b49b9cedea06af3f179d709ee73f1ad4cf917cc36dac18fcbff5bd75a6b2e45000000000600656500ababffffffff6f332918185395cb71a973e5e74b52c99f0871c0a8a05ed702a6d09c471b4b110100000005acab635100ffffffff01f0705b05000000000553ab005251d1b29ed5",
            "",
            1,
            -781135472,
            "c7974a8e181004694be2ef1f2d52c2d356d21242544c90d66e9090d1700b0cc7",
        ),
        (
            "0100000002fad0a97aa3e233de162f07acf98ac71bcb862c4f829067d1272faaa5b83649a5010000000451ab0065c12e514a5f1c968a6243d106469d492e5d5466e7180808d72d55a91c7c6e28abf10ebb3e02000000076a53ac63515200ffffffff045d8e46040000000001ab5cf3a50300000000026a52d824b3000000000001accb0ee101000000000000000000",
            "5165",
            0,
            -879957748,
            "832e824b845eee26e854cb0f37ebc8b7e4bea0ae196c820e5492bcb2c67227ea",
        ),
        (
            "0100000002450b334082036ad5f896842b69fe667355ed12d845bfd78cd69f171b6f6aa4640100000004ac5163653d3a04aff99f3163f3abf97e1fd6bed6cb4da83863849fa29ab2847742ee21c3f0f2b0ba0000000002abab745d164301c75a5b0000000000030065ab00000000",
            "ab6a5253",
            0,
            1412217334,
            "37965267c6c3f0f7e7336cda4211cb2fe2fe451ec5c567814bc7e9d4622e3d70",
        ),
        (
            "010000000266fdefd27f8471414b56d9409e9d63dda20e4c50261cc7e723d0b9a9e39fd70303000000045163516affffffffb019a898d96930fa052533e32f11e53d1c6288190002f9c6b97dc256137c94fb02000000096a6a5152ab516552ab01e370ed041593bb05000000000863ac0052ac005163f5bc0204000000000963ac5100ac52acac009604f405000000000952ac63ac5152000051a58eb6000000000006006a6a00636500000000",
            "630065ab",
            1,
            -1959689869,
            "b1d880a93505565a8f06753b27ba536929b2909bf3d721d19f3210d77373cb84",
        ),
        (
            "0200000003991f574c18a8ddf5510a9543e01c5e60a67e11dd3a881b57eee638f4c3ed3a6202000000076363abab6363acffffffff54726f5c2fac2979114b20f04691eec50208a0ea1f2c984e4df32b4ca5f6625802000000080051acac65635252fbc01868001b6734f4b360d0242caf952e402cde9bbe2521faa97c8bce685cbccc398dbd030000000163ffffffff0358c028030000000001ab73ea1a050000000000c987d80500000000040065ac6500000000",
            "52ab53526a",
            2,
            1688960160,
            "8498ab7266c94164e33a89468233ab0533703a8f0bae8ff3afff24fd7c4177d7",
        ),
        (
            "0100000001d2635f758e110319f4cabbb228bc0cedd09af5ce403a4109ce46e1632acecb5c01000000066aab00acab00894a67d9011cd1060100000000003f81a948",
            "ac6aab005353",
            0,
            -1962536388,
            "ac093da67c3f0bc1749940c221a11e091aa89dd2f1ba4d7fc0e1676f763ba37a",
        ),
        (
            "020000000325c100ef7f8abb40737771a21625fdc8a122832f444d21e50bfd56db310faab10000000003516a53ffffffff67166672b773d45ec22f1176f250385e3a2147a44256ff57ed218d2a8296ac090200000003535300d792d102bfddc1933e662c124c7f8670cecbdb2f9bdff2d4c9f38f81393822391b69108e0100000000fe300d5e01fa3420010000000005656aac63ac0c571bab",
            "ac6a5152",
            1,
            -2100181403,
            "c50c3806b335f90dc4feafc47fa2d6acae7d4bb4bf810f2a27409c875507b37d",
        ),
        (
            "02000000034e7ca8da4de9bb1e072ea7c646a495bcea6102776d960a11a815fa37dfec82210200000001abc9fd4c2419ec2d0bf72242237f83b35b6d4bb155ac27548f382602f4ccf111b5d8cea6fe0200000009ab51516352530053abffffffffd6bca164813754333caeff1892413f044b8f345dae1a33f68e185def28f1f8ab010000000153ffffffff04733be30200000000056a00ac0052144f70050000000003ac52004c44b904000000000040e7660100000000096aab63510052ab52521bf08a66",
            "6365",
            2,
            488840860,
            "ced494a3b4e3f4388eae3eedd393387f8f5dcbb13f0d3110718892434fa01316",
        ),
        (
            "0100000001aebb18e98aeabba02a191864a73bd575e58490a866a8262a0f911c11dcf6ec24010000000763516353ac53acffffffff0261bf45010000000001528ff3ad030000000009656a5152ac5152635100000000",
            "",
            0,
            851573804,
            "04232347c62aac4c0050cc8543e73f1f25b66d0217ce8f7c5e7636e15d6fa09d",
        ),
        (
            "0200000004b721d49a1fe2565c73383714b923480ae507f6f9d898096f37b878eb2133940a0100000000ffffffffdc9d4878013310ded66c959fd3bc626abd498174c0cf39032054515f2719396a02000000046a6a65630eb0f55917f1271756ad65962f45af3f55f806070d3916ecc5addbbb6570da0dab7111550300000005ab5351abacffffffff9c4e7f5193cac68c200dbbbb224c3d030fc9891b482e67962a33bf6e3debe74a000000000353006a5cf3224103586c4802000000000753536a526353538752d504000000000096a9e20400000000056a0000006a00000000",
            "51abab53ac5165ac51",
            1,
            -990855379,
            "4cfb954baa82128d45bde498d0d791dc0c85bf0ac763e8ae276ecb96edfdd23f",
        ),
        (
            "0100000001ee3282adeebdbc9b7c610ad06bd5638b37c7ad0258e1a9c632ae9fc380148383030000000665526a00abacffffffff0107daa1020000000006636a526365536619e606",
            "5153",
            0,
            -625214744,
            "b4cc68bac81b1bb1e197c35b8a2e94cef59d3c3c7f9017be17c8797e3b448f85",
        ),
        (
            "01000000039a8b05ba0d598f08ac18390c01df5a9e4eaa324825dbee61cd7b331c707f606c0200000000ffffffffbb602c0b7a657e66c185ce6644aff2b5984f7321709c7ea0e9c9cdc5c19638f6020000000029c465cd8fc419ce7f46c6f49367f1914a621af0ba131c72bbbcdbbee14ba236c8b359c8010000000652516a5353acffffffff03f713b404000000000765650065ab6a537eafad030000000001518245f9020000000002535200000000",
            "63ab0065526a65",
            2,
            1034512125,
            "16879f2d3216590058284c730d3f52b78bb0708cd5be0673c9efdaca6d447c72",
        ),
        (
            "02000000030a0565b185e4f2ac33975d95357b9346323ad725abe53a1f1c13f173505e4ccd0100000009516a6aac63ab63ab6afef31f3b8bc5cb473b26a9025cf29debfde76fe0ec03e49cc76534615b1cc8b3101abc90020000000963530052636363acab627130e1aa9921c52cbf4accef387b397d1167c9bac29f32b50b9be625d1f57a6b798b8600000000080051636aab65abacffffffff02c5baa6030000000004ac5265001e9a6d02000000000363526500000000",
            "00636353515253",
            1,
            566500037,
            "722532eeb71244301d153a34b4734a546044a9a56b79bb396fd94fce8ea66adf",
        ),
        (
            "01000000018a0a2e10bbbb1f634c5e12ffe6e4aa707ef1912ae40cc78f6deaaf0e9a208e7703000000036a5365ffffffff0182b2bd0400000000085163536551536565adf9d8b5",
            "00ac0053ab51",
            0,
            562883043,
            "e37ebf997f443dc859999eb8f0095f0a594c8fadeb9e9def6f04c4fd032b38ec",
        ),
        (
            "0100000004ce40d64bc378d57bf593327cce06c719dffcaeef4328b2bcf24a4efcb00c7c7802000000026353ffffffff5891382f9b83135739d03317c6b8396ff4eeb84de632ace725f2fa72de6144a80000000003526363ef1f2828e430ec309ea81fb2de43b90fd0f36405ddab41000995f18c525db3b4c5c02480010000000251abeb1c6cd395afce6374f166ff1a4ad90d0a1fc2c4c5545d0781115abe3cd61b7eeba43645010000000365ab63c1870b1104a4b752040000000002ab630f51f40500000000003654260400000000020065db867101000000000452515253698bfc79",
            "535152",
            3,
            858773725,
            "c0411817beae25cb456bfd66612dc0da4b8a64506f3b17e7144d010c312a29b3",
        ),
        (
            "01000000047ba7d52ae60d42cb670e59c1726fa3d7f5e5c82dcd05554c444a4b5df4159f870000000008515251ac635263512e198f3b41e2a4c26b6811699c436ba26540e7da47e15eea4e1a666a2a2a3f7c907f25850000000000ffffffff457c1bfddedabe16f63acf045e6840c9749a3bace5c771dd596d0a98fe99515f010000000151beaaca7e1e3d6dd82864f3f5601e93bedaa61b73f452594e32b9e85a3ae035b636d697f80300000006ac5165acac51ffffffff04527141010000000000d59cca030000000009525353ab516553ab634fe5e1000000000008655200ab6a65abab8c42210300000000026551f355b309",
            "636a6565ab6565",
            3,
            663863489,
            "60f11d0658a3f319d63c124caeb64d6980e933b9339ddd2ec68f759aca69b509",
        ),
        (
            "0100000003fdba841f1f55b602d5254fc0f0866a4dad0675b24da325a50db7ab203be8b19400000000036a65531a63327b8d4ad361b0f39ab156d3db8e3088603325117be0835eab1e37d42cf66b6b8ade010000000600ab6551ac52bd919514efe08d7875b7f78705b424d17adb3c4308d60cefcae04263dc55c7b2b17ca0280100000007acac53526a52ab8100dc800319ae6305000000000451536aac5df7c8000000000000a7401104000000000765536363006553c7c21122",
            "006a636352",
            0,
            -872945930,
            "aa4a1256a25ccb431fcd0626661039c109c367b959e95cfc7443b6a00a99aec7",
        ),
        (
            "02000000029bc0c6510aefda97d91546128b9aaab6f3f6dcae5dff99814c7152803dc142070300000002536380f4074dd0b4bfaf4fca0724dde46dc30a54789c33f0b1f3faf24b68fdd9690275c7866d0000000008630063535163ac53ffffffff03b5285705000000000700656aac006363e79f9f030000000000f2083f050000000005ac53ac00ac00000000",
            "6351abab00ac63",
            0,
            -765478768,
            "b7329eda60f25081e4b24477c87c3847ee274be252c9ed86ec7b2a0c2255a4a3",
        ),
        (
            "02000000019d7a92d2eeaaee3f6bf864f651a3456e455326b30a3d64cddd161fbac5b4edf00100000008516a5352636a51633b61a07d0363af760300000000000d6258050000000002636a729907000000000003ac516500000000",
            "6a5251516a52516a65",
            0,
            1438924377,
            "04ca984a84352c0ca3d7fc76c7e42b035d797d045ffa8abb6be95d729979390b",
        ),
        (
            "02000000025d67d20d865f4669403c4622470c8e1ceeb5ee332e12def53eff9e128370f84e00000000076565ac52530052ffffffff17b3c304d8277a26fb659cf805f548dcfbcf703bbd421e5fe6be3a2936e62888010000000151ffffffff028daf3d01000000000863515363ab6500650fc8bd02000000000352635200000000",
            "6a6553ac00656552ab",
            1,
            -51831032,
            "ecbc74cf25c3a2ee37e3cc5bd4a2f5a7e5997d420a72cf379d05e784738bb88c",
        ),
        (
            "02000000034041bf68db43b74cab112fcb56ab3dedafe0fb1758f4847442fe2bd40a0725ee0300000005ac5353ac003cf4fe2dd3032e360ac658d98ee52cc0d0d2f71c21cb42c73a7f1baf57e296b6ef6bee4600000000096aab63526a656300abffffffffe0f7dc68cd77812d7ea3710036d694c304c9b51f29f6a1a8e3c84af33ef9d4800300000000ffffffff02355106050000000002ac5270ffd902000000000953516551526a536aacacbf86d0",
            "ac",
            2,
            1798167899,
            "ef51bd20e894b2a129ab5d6a2a39a073f41d5b7c0736420840e6131a1f421efb",
        ),
        (
            "02000000045e5c985d7af9a8b77585c0a8776c71076b9f0a80f16e2fdea0b1be235d80a1e900000000056aac6353510ed52420f0ae72bcb5a65710b5b535ee3af93fb3c7ce81f232e0852f5ba26d6efc8f052c0300000000fffffffffc18ad635b8919eaf50a945ed834dcc2ac8e63e88a793a97c7bc8abfc1a2df1900000000066a536565536300943e0289f7d090bd9477db3d13c7242ba9c6ea0c3d56ab76ba56926c6874bda07da10202000000016a8ba47d7f029b98790500000000086a51515300abab6559857e0200000000045152536500000000",
            "abac006a63ab",
            0,
            -601193396,
            "4e1c7e20d3a9f95ad797059b129536dc13ee25b9a88989988fe9e0fba254345a",
        ),
        (
            "010000000122624e8ef8840956eb4848adcb1a593ce08e033be49f057d821e264a4532e0b300000000096a6300ab656a516300ffffffff01f065c3030000000008acac6aab006aac5100000000",
            "abab5163ab",
            0,
            547503330,
            "98336c594ac9301492156e61154c1dcee3032a52b147f82c38361c52315c353e",
        ),
        (
            "0100000004bf611ae10ba928ac715d38e7feb6f3d0447331fa709c6e41e5ef2dadc4a4b5d20100000009ab65656a6a5352636a76231dc16e00f6892417d2f0b4a065b6f12d42a14ff64e89ffa0526891413e29b7906365010000000653ac536565ace4a97d32cc9b0275cecb48cf2933e5e258b435c02e0ab38e43c610c64f9d66f5d3c485fe0300000002ab0091a01f0250567aae030c4760efaa089c216231e7da42a443bbfc0c6aba4ac425a20df9160000000003abab00cc9935e3016585410300000000095351ac5152ac65005300000000",
            "ac",
            2,
            215439119,
            "12ba36b2b267f4fc87b327ce951050b66ec5aa5c5f49b60096498fd9de7e35ab",
        ),
        (
            "01000000032812f5302ce98836c0f7711e199b60a2308ed1e39ad943754d9c94ae5902bb6f01000000080063636363526352ffffffffdd23825163ed552286f8122817b915d696f08da6950d7049be8930da3c9401560200000004abacac63ffffffffc2b5595f77ccd99e69b5b78226dab768ad1677aaf61d269de424c3050f1a58f1010000000100ffffffff02362568030000000004635151acda694501000000000165f8a3a2ab",
            "5365acac53536300",
            1,
            2119151725,
            "b84788bad1f7251ac4c7cfe251ec37a5a1214474fd31f12aaba4582cf80f72f7",
        ),
        (
            "0100000002254a5dc2990e23cb0c58f60b765592f193d8ce6b3c8e986d3be7f52b4712482b0200000006006a6553ab6a64cfdba87265b3a56422411671ee15c874ff06c3b188789bd2cd3a44e9e16aa5b42739560100000002ab51ffffffff04fdc49d050000000002636ab90b5d0300000000026a52bfb9d3010000000002acab53b5a50300000000075363655163ac53f3f59eb4",
            "63abacacac00ab",
            0,
            1791253063,
            "eaa53fc503386c9c2354a9c5ceb63cfad514fe3ef3943bc697a9a9c090978e20",
        ),
        (
            "02000000012731d2baf052bc16fe4c60db5aacd1d700d7f953499ef5f386c25a792b773140000000000451005251ffffffff03f3da0f0100000000036363ac62e5d2000000000002acac70e58d040000000003535153418b9f67",
            "515353526aabab51ac",
            0,
            1830785537,
            "b990eb60a5ef4e594d7fb2b7500ef34611146486ba663f495ee135f981541569",
        ),
        (
            "01000000030bbfe029c5ed622859bfeb1b06b48e5a4eded5ef20554493811792a628f61400000000000665ab6a520052ffffffff0afa9acd157b4f7069574cc2c8ab45d1d59267b79e8c662632988b7ad3c24536000000000953ab005151ac5165acffffffff055ed8837dc7480c535380ae064eba832927cbc33aed5f16fa8630940c05fd510200000006ac5363ab51004d053c5303a061e5040000000001ac030356020000000004516363ab20bed0000000000001518a80c863",
            "65526551",
            2,
            2040753955,
            "8cabbe02bb2c66c797c56d1032ae0f0c5eac9390950e5d9cff6c7fc66ac5c349",
        ),
        (
            "0200000001c1e4e3c12ec222c39417d24db930601d5fddbdaccd582f013ac9fece191edd89030000000763655163ab0063ffffffff01aa0ded010000000001ac00000000",
            "acab",
            0,
            -1936841469,
            "4f5d93a2cc86145e32a6cee05b8d8040ddfaedb5b00f04e095319889594f5669",
        ),
        (
            "0100000001630f55ef2b9ddfc91075aaafd6b26da42a7abf54da996390f2043a29022017380000000002acac95b2b692048a8bbc010000000007525351516365530efd4801000000000865ab635365ab65655a1b4a020000000006ac00005352ac9f607303000000000652ac6552526300000000",
            "656552656aab",
            0,
            -826076830,
            "7edca57c2924ea4a8415c152f16eeb6392bf5d81421acbe5a07cf16700cae3cc",
        ),
        (
            "0100000004823ce8d6ac5ae658df438769f1c84d410dde5a99501a5dd6ef94e2b18872b0e5010000000753636aabac00acb6b1f8ebbd712fc7c88a0407936d436b10c03126836d35ad1ef504b7797580bd12600fa303000000065151ab635263020eaecd832b15b2cc036af3aaa4a90ee714211bce6e18be9e76fe5168aceb090e5d9e1201000000026500d82f1c7c88173f57358cf609844705d5a9e41a646ec707a95dc649cf796cdf87d9ad80430300000008ab535200ab006a00ffffffff03d8c326010000000002ab52c01417020000000002ab51583f7501000000000665ac63656352059dcecf",
            "ac",
            1,
            -216307583,
            "e6d8d84358409af800ed042ccea5cb3dfeb674f8cf843b7eddb0d807c70d8aca",
        ),
    ];

    for (case_idx, &(tx_hex, script_hex, input_index, hash_type, expected_hex)) in
        vectors.iter().enumerate()
    {
        let tx_bytes = decode_hex(tx_hex);
        let tx: Transaction = deserialize(&tx_bytes)
            .unwrap_or_else(|e| panic!("case {case_idx} tx decode failed: {e}"));
        let script = ScriptBuf::from_bytes(decode_hex(script_hex));
        let got = legacy_sighash(&tx, input_index, &script, SighashType(hash_type as u32));
        let expected: Sha256d = expected_hex.parse().unwrap();
        assert_eq!(
            got, expected,
            "sighash mismatch on case {case_idx} (input={input_index}, ht={hash_type})"
        );
    }
}

#[test]
fn bip32_official_test_vectors_2_and_3() {
    let seed2 = decode_hex(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    );
    let steps2: &[(u32, &str, &str)] = &[
        (
            0,
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
        ),
        (
            0xFFFF_FFFF,
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
        ),
        (
            1,
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
            "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
        ),
        (
            0xFFFF_FFFE,
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
        ),
        (
            2,
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
        ),
    ];

    let mut xprv = ExtendedPrivKey::from_seed(&seed2, Network::Mainnet).unwrap();
    let mut xpub = xprv.to_xpub();
    assert_eq!(
        xprv.encode(),
        "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
    );
    assert_eq!(
        xpub.encode(),
        "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"
    );

    for &(raw_child, exp_pub, exp_prv) in steps2 {
        let child = ChildNumber::from_u32(raw_child);
        xprv = xprv.derive_child(child).unwrap();
        let derived_pub = xprv.to_xpub();
        if !child.is_hardened() {
            let pub_only = xpub.derive_child(child).unwrap();
            assert_eq!(pub_only, derived_pub);
        }
        xpub = derived_pub;
        assert_eq!(xprv.encode(), exp_prv);
        assert_eq!(xpub.encode(), exp_pub);
        assert_eq!(ExtendedPrivKey::decode(exp_prv).unwrap().encode(), exp_prv);
        assert_eq!(ExtendedPubKey::decode(exp_pub).unwrap(), xpub);
    }

    let seed3 = decode_hex(
        "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
    );
    let m3 = ExtendedPrivKey::from_seed(&seed3, Network::Mainnet).unwrap();
    assert_eq!(
        m3.encode(),
        "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6"
    );
    assert_eq!(
        m3.to_xpub().encode(),
        "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13"
    );
    let m3_0h = m3.derive_child(ChildNumber::hardened(0).unwrap()).unwrap();
    assert_eq!(
        m3_0h.encode(),
        "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"
    );
    assert_eq!(
        m3_0h.to_xpub().encode(),
        "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y"
    );
}

#[test]
fn base58_invalid_wif_vectors_rejected() {
    let invalid: &[&str] = &[
        "",
        "x",
        "37qgekLpCCHrQuSjvX3fs496FWTGsHFHizjJAs6NPcR47aefnnCWECAhHV6E3g4YN7u7Yuwod5Y",
        "dzb7VV1Ui55BARxv7ATxAtCUeJsANKovDGWFVgpTbhq9gvPqP3yv",
        "MuNu7ZAEDFiHthiunm7dPjwKqrVNCM3mAz6rP9zFveQu14YA8CxExSJTHcVP9DErn6u84E6Ej7S",
        "rPpQpYknyNQ5AEHuY6H8ijJJrYc2nDKKk9jjmKEXsWzyAQcFGpDLU2Zvsmoi8JLR7hAwoy3RQWf",
        "4Uc3FmN6NQ6zLBK5QQBXRBUREaaHwCZYsGCueHauuDmJpZKn6jkEskMB2Zi2CNgtb5r6epWEFfUJq",
        "7aQgR5DFQ25vyXmqZAWmnVCjL3PkBcdVkBUpjrjMTcghHx3E8wb",
        "17QpPprjeg69fW1DV8DcYYCKvWjYhXvWkov6MJ1iTTvMFj6weAqW7wybZeH57WTNxXVCRH4veVs",
        "KxuACDviz8Xvpn1xAh9MfopySZNuyajYMZWz16Dv2mHHryznWUp3",
        "7nK3GSmqdXJQtdohvGfJ7KsSmn3TmGqExug49583bDAL91pVSGq5xS9SHoAYL3Wv3ijKTit65th",
        "cTivdBmq7bay3RFGEBBuNfMh2P1pDCgRYN2Wbxmgwr4ki3jNUL2va",
        "gjMV4vjNjyMrna4fsAr8bWxAbwtmMUBXJS3zL4NJt5qjozpbQLmAfK1uA3CquSqsZQMpoD1g2nk",
        "emXm1naBMoVzPjbk7xpeTVMFy4oDEe25UmoyGgKEB1gGWsK8kRGs",
        "7VThQnNRj1o3Zyvc7XHPRrjDf8j2oivPTeDXnRPYWeYGE4pXeRJDZgf28ppti5hsHWXS2GSobdqyo",
        "1G9u6oCVCPh2o8m3t55ACiYvG1y5BHewUkDSdiQarDcYXXhFHYdzMdYfUAhfxn5vNZBwpgUNpso",
        "31QQ7ZMLkScDiB4VyZjuptr7AEc9j1SjstF7pRoLhHTGkW4Q2y9XELobQmhhWxeRvqcukGd1XCq",
        "DHqKSnpxa8ZdQyH8keAhvLTrfkyBMQxqngcQA5N8LQ9KVt25kmGN",
        "2LUHcJPbwLCy9GLH1qXmfmAwvadWw4bp4PCpDfduLqV17s6iDcy1imUwhQJhAoNoN1XNmweiJP4i",
        "7USRzBXAnmck8fX9HmW7RAb4qt92VFX6soCnts9s74wxm4gguVhtG5of8fZGbNPJA83irHVY6bCos",
        "1DGezo7BfVebZxAbNT3XGujdeHyNNBF3vnficYoTSp4PfK2QaML9bHzAMxke3wdKdHYWmsMTJVu",
        "2D12DqDZKwCxxkzs1ZATJWvgJGhQ4cFi3WrizQ5zLAyhN5HxuAJ1yMYaJp8GuYsTLLxTAz6otCfb",
        "8AFJzuTujXjw1Z6M3fWhQ1ujDW7zsV4ePeVjVo7D1egERqSW9nZ",
        "163Q17qLbTCue8YY3AvjpUhotuaodLm2uqMhpYirsKjVqnxJRWTEoywMVY3NbBAHuhAJ2cF9GAZ",
        "2MnmgiRH4eGLyLc9eAqStzk7dFgBjFtUCtu",
        "461QQ2sYWxU7H2PV4oBwJGNch8XVTYYbZxU",
        "2UCtv53VttmQYkVU4VMtXB31REvQg4ABzs41AEKZ8UcB7DAfVzdkV9JDErwGwyj5AUHLkmgZeobs",
        "cSNjAsnhgtiFMi6MtfvgscMB2Cbhn2v1FUYfviJ1CdjfidvmeW6mn",
        "gmsow2Y6EWAFDFE1CE4Hd3Tpu2BvfmBfG1SXsuRARbnt1WjkZnFh1qGTiptWWbjsq2Q6qvpgJVj",
        "nksUKSkzS76v8EsSgozXGMoQFiCoCHzCVajFKAXqzK5on9ZJYVHMD5CKwgmX3S3c7M1U3xabUny",
    ];
    for s in invalid {
        assert!(
            SecretKey::from_wif(s).is_err(),
            "invalid WIF unexpectedly parsed: {s:?}"
        );
    }
}

#[test]
fn tampered_ecdsa_and_bls_signatures_fail_verification() {
    let sk = SecretKey::from_bytes([0x19; 32]).unwrap();
    let pk = sk.public_key();
    let digest = [0x42u8; 32];
    let sig = sk.sign_digest(&digest);
    pk.verify_digest(&digest, &sig).unwrap();

    let mut bad_digest = digest;
    bad_digest[0] ^= 0x01;
    assert!(pk.verify_digest(&bad_digest, &sig).is_err());

    let mut bad_der = sig.to_der();
    let last = bad_der.len() - 1;
    bad_der[last] ^= 0x01;
    let bad_sig = EcdsaSignature::from_der(&bad_der).expect("flipped DER remains valid DER");
    assert!(pk.verify_digest(&digest, &bad_sig).is_err());

    let bsk = BlsSecretKey::from_bytes_mod_order([0x33; 32]).unwrap();
    let bpk = bsk.public_key();
    for scheme in [BlsScheme::Legacy, BlsScheme::Basic] {
        let bsig = bsk.sign(&digest, scheme).unwrap();
        assert!(bsig.verify(&bpk, &digest, scheme).unwrap());
        assert!(!bsig.verify(&bpk, &bad_digest, scheme).unwrap());
        let other_pk = BlsSecretKey::from_bytes_mod_order([0x34; 32])
            .unwrap()
            .public_key();
        assert!(!bsig.verify(&other_pk, &digest, scheme).unwrap());
    }
}

#[test]
fn high_s_compact_ecdsa_recovery_bip39_nfkd_and_bip32_batch_deriver() {
    use firo_rs::crypto::bip32::{DerivationPath, PrivBranchDeriver, PubBranchDeriver};
    use firo_rs::crypto::keys::PublicKey;
    use firo_rs::crypto::mnemonic::Mnemonic;
    use std::str::FromStr;

    // 1. Regression for [CRYPTO-BUG-1]: PublicKey::recover_from_digest must recover the
    //    exact signer PublicKey even when handed a valid unnormalized high-S compact signature!
    let secp_n: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ];
    let sk = SecretKey::from_bytes([0x27; 32]).unwrap();
    let pk = sk.public_key();
    let digest = [0x5c; 32];
    let (low_sig, recid) = sk.sign_digest_recoverable(&digest);
    assert!(low_sig.is_low_s());
    assert_eq!(
        PublicKey::recover_from_digest(&digest, &low_sig, recid, true).unwrap(),
        pk
    );

    // Construct the equivalent high-S signature (r, n - s) with flipped recovery parity `recid ^ 1`.
    let mut compact = low_sig.to_compact();
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let diff = (u16::from(secp_n[i]))
            .wrapping_sub(u16::from(compact[32 + i]))
            .wrapping_sub(borrow);
        compact[32 + i] = diff as u8;
        borrow = u16::from(diff > 0xff);
    }
    let high_sig = EcdsaSignature::from_compact(&compact).unwrap();
    assert!(!high_sig.is_low_s());
    assert_eq!(high_sig.normalize_s(), low_sig);
    let recovered_high =
        PublicKey::recover_from_digest(&digest, &high_sig, recid ^ 1, true).unwrap();
    assert_eq!(recovered_high, pk);

    // 2. BIP39 NFKD normalization accepts fullwidth ideographic spaces (U+3000) and matches ASCII spaces.
    let ascii_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let nfkd_phrase = ascii_phrase.replace(' ', "\u{3000}");
    let m_ascii = Mnemonic::parse(ascii_phrase).unwrap();
    let m_nfkd = Mnemonic::parse(&nfkd_phrase).unwrap();
    assert_eq!(m_ascii.to_entropy(), m_nfkd.to_entropy());
    assert_eq!(
        m_ascii.to_seed("ＡＢＣ"),
        m_nfkd.to_seed("ABC"),
        "BIP39 passphrase must also be NFKD-normalized"
    );

    // 3. Hardened DerivationPath grammar ('H' suffix, rejection of '+0').
    assert_eq!(
        DerivationPath::from_str("m/44H/136h/0'").unwrap(),
        DerivationPath::from_str("m/44'/136'/0'").unwrap()
    );
    assert!(DerivationPath::from_str("m/+0").is_err());

    // 4. PubBranchDeriver (single & batch) and PrivBranchDeriver match ExtendedPubKey/PrivKey.
    let master = m_ascii.to_master_xprv("", Network::Mainnet).unwrap();
    let branch_prv = master
        .derive_path(&DerivationPath::from_str("m/44'/136'/0'/0").unwrap())
        .unwrap();
    let branch_pub = branch_prv.to_xpub();
    let pub_deriver = PubBranchDeriver::new(&branch_pub).unwrap();
    let prv_deriver = PrivBranchDeriver::new(&branch_prv).unwrap();

    let batch_xpubs = pub_deriver.derive_children_batch(0, 70).unwrap();
    assert_eq!(batch_xpubs.len(), 70);
    for idx in 0..70u32 {
        let cn = ChildNumber::normal(idx).unwrap();
        let exp_xprv = branch_prv.derive_child(cn).unwrap();
        let exp_xpub = branch_pub.derive_child(cn).unwrap();
        assert_eq!(batch_xpubs[idx as usize], exp_xpub);
        assert_eq!(pub_deriver.derive_child(idx).unwrap(), exp_xpub);
        assert_eq!(
            prv_deriver.derive_child(idx).unwrap().encode(),
            exp_xprv.encode()
        );
    }
}
