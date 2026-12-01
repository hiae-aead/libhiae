// HiAEx4 test vectors. The specification doesn't cover the parallel variants, so these come from a separate reference model that also reproduces the HiAE and HiAEx2 test vectors.

#include "HiAEx4.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_LEN 4096

typedef struct {
    const char *name;
    const char *key;
    const char *nonce;
    const char *ad;
    const char *plaintext;
    const char *ciphertext;
    const char *tag;
} TestVector;

typedef struct {
    const char *name;
    const char *key;
    const char *nonce;
    const char *data;
    const char *tag;
} MacTestVector;

// Plaintext of the multi-chunk AEAD vector, and data of the multi-chunk MAC vector
#define HIAEX4_LARGE_MSG                                               \
    "51c8cea7420b1faa72ab337cdfdac830dc9b8bf4e1bdfad2e8658be98ea44392" \
    "7d8473a16415c56cfe7d18594b104ae5e1dc7477fbdaee9ab447ab82e5568bc0" \
    "1ba7f34bfb7b869c54e3495c039d7b67c96b682c6d8fceff7f28fdfb0e2c6837" \
    "f0d6920e45f2d6b0b4569b01e76721e307671037c4a6990add6743ec670aa196" \
    "2f829463a776afd06052b081d171d32fedd85de8710b4e12743b28908654724f" \
    "3dd7e75025bb97bae8129df3c4e64bdbc32595da4265e3f80939bfdab744e82a" \
    "4fb5423e35ff79e3a4561e7c743466ed7a583f3729d0eaff93491d574a7148d4" \
    "84078c9599193fe37dc85e0de5396a418de509de4c7a823cbd4013d1918b75e7" \
    "3f9a8e8cbab1856356d53b01259c2ee97fe38e5d63209bd7f2092e6f19b97883" \
    "560039cdf3942bf356b54e9c0ab1ce102b4dac346b96eca427fac3ac934736cd" \
    "1b52e626adb362ae260ff1541b37e6955a366ecf3924252db5a1a0a8a7eae874" \
    "9b3f9253b25f42ef3f549675e92f1018c5e50a4189346724596f16815dbeece3" \
    "1bdf695ca6623e0acffb7a66a168f988a24dcbfa772be3a4b2bd6014e97bd5fc" \
    "210fad6a0a5d5ca604a2a80c62c46b3ad51fe60ed197cf930263b38be404ed47" \
    "9de9bb42f27a584b4ba007670a36b42097a768ba48194b7b10b9187146a00d82" \
    "36c3905ad24f8b359f429c48620a8c26a2cbafa93a1c044ce9592834f7988dc6" \
    "63eedd9c3364ecd799ada7f8a0bfbb54ca17bd968b6c6482c8af73e2888a662f" \
    "8612d7d6ab73e3d1fb97568a142f2a780b2863766a70ba3c8518c0a93c5409a7" \
    "57babfcff12e05b6d75af629a36533cabaae4a40b797a9d500c93e652dc7220d" \
    "f8f0872b1e84a0a10fc5431d00a58466d4809f6b182529ea105645ffbd8b3b6e" \
    "112fe693c767c16d53992aef87654f2c4f033422737bb4cc76639f88c011dded" \
    "f60682757e4c989de04717997cd1f0f1c5ee8499067cd4a6d981e8f1107eb993" \
    "b90fbce910f1627f59c7c9d0726f1f3ed932627855f7a2ab41bed8c0dcafefbd" \
    "c245dae7f54198325822d846d19d92cea39bc3adb6af7c62c3adb92c77ce790b" \
    "c703440fcff056fbc09ced1b72e4a7a701146df4b4098ee818f966e5a4f3d257" \
    "ace7bf6a02d36013376266ebb9a42774f669fbb12bdb63a8b842ce50b5ecab25" \
    "e3c824e463d5642b7e5e5bde037e506da13c01ee8291b9f1f5152b50d352e783" \
    "3c78c44202804a7a6ffe85bfbe82852e7577c80114dd5bc3498f1de365876175" \
    "a537ba58cf82ca689f20c71a756299d8759f2df62f9687f8c1c3218e86a7a7ca" \
    "67cddf2aff9a10b665fcc12e73fb56d449f7708f016602ddba92b66430beb9a2" \
    "7664b45a68324f97234eb6a85da381f5dc70d834d2b4fe3f08a549cfe7d4ae25" \
    "675990f436b0ea5b7110f639596c3e8abeaa26e91ba66a6ac7e6bef6bda41874" \
    "ccd3c838984941d99dea89809b39a81c5d69316a70ec560c2b70d655f8f05ed6" \
    "8345da54da43fce1b659c1dcc588af1fb13ec305f4fcfa8e5f9cc3ed86274b12" \
    "ebf23de1c5ecc62ebd6734fb62ac0eee18210141944b9b700c8fce6a2f432797" \
    "3f1d06c7d8d1a3ee672895e95f7c00e2a0cbb4fe2d18dd2410b92d76a8c92e33" \
    "a648fd8ff136d5c14ea5334a8dd58ad8316f65be2c45cca15981020b9daf4f3f" \
    "1d4d374889e1b02b12278168709fa60ac7bdaed89bf6822e18a0735a8fb335de" \
    "e6bb6484d11d56e98b332424dc95db454935ee8dfd86fe10e0107272d3e3dacb" \
    "c77f2cde1307ab9f6bdd2c720b720d8d3186cf8ea4884ab5e4cf5203ade9eba9" \
    "811775b637f95504547e46e534a1c4d86aee797f4f16aaf56541143ed85caaf6" \
    "5d4877d3d0fc6c1961628779796468b8050a20890cee15c48f3a3e4787ac62d5" \
    "cb2cd79e1d2b38a41a254c9a95517ce7b552c49a487634d9b4c96d0b5c4d005b" \
    "3ba2c70e3fb7a864af3de1b76a4614dbbb33b36592aef010cee7efee3da97264" \
    "e4543eab929734a064c31f345ab617a8a194a01780c439224b0f12048564e118" \
    "7deaaa276b4291f4e94081dc7053f4f9612abd7be7851e9389956762e4921a1c" \
    "808f29cd469d5d23cf43d148d9be698386c7f2fdaa3b0380cf8879db853df597" \
    "f9e6066f82f487ef691a074626d3df2a11bb44c6f929884f73a17c95eeefdf3e" \
    "4b458070f69b4854875f2d00b2e0f70c7a03526ac7501ca0b414c5eb7a5eeb40" \
    "6b0de97775a2314eb86d767dd330cd3dd563e9db304fb27695bb6a5752e2fe55" \
    "470f1ae105adb8415acfcdf9007b98afe0fd11bc46a471ff51794343c649d6dc" \
    "d367b293601f49097d2c3774cad128fe254aa7174320c27d4296f8537d6c61fc" \
    "95ea280c01ea1f01a952ce5c100ac3895ec70a7f3a5ff7cc1a0d55f550a9468d" \
    "349e166556eff136ba93c750078d337810d8babf310af2291f80a1b0c91c2531" \
    "35facbd0eab80ff79b4db0c7f21efabfacebf164ed16aea640d4f6e698012d65" \
    "2c6a4a0bbe8a478e8bd8bbf29df7bd0a4988bddbd3420d56869066d55fbe39f2" \
    "f19c7e3acfa098dc66c4a1d78c9752ffe7c09654a892e74331059e7a4cf490ef" \
    "eb34ab7dfb85b0c0d69ae1eb027c1d1d575a4ceda09696d76faa6f32fb01b918" \
    "cf49cf17282dac6940eee4e95b7f02d2830897ef74002b7d83fff6f37204e3d7" \
    "76b8148aaa2ad14d7213a1e69a1111e1fb396dcd96a8e19822bcf88754319b6d" \
    "f00c0f78c98df404f987905f4f01af9cd4d6fb426981ea6ae9886e22c37f4d98" \
    "bc04eda20dae4a64788a09d6015b79b008c3df380b4f838cb2540ba51779ce3e" \
    "385f2b00086935e6ed2b2e971cdadf707e819ae3756a98bd9cf449bd5a8236fa" \
    "6077ce684996a77f5d51502dc35d7ff442b4ee80b83467a48486ded1e3e7a378" \
    "252be6dd814cae3107c6f110f3dff58b30cb8f4121bf4ea092a803d41acea141" \
    "ff85a4c322b2b6673f6f605d452b509253d95c4b"

static const TestVector test_vectors[] = {
    { .name       = "Empty plaintext, no AD",
      .key        = "4b7a9c3ef8d2165a0b3e5f8c9d4a7b1e2c5f8a9d3b6e4c7f0a1d2e5b8c9f4a7d",
      .nonce      = "a5b8c2d9e3f4a7b1c8d5e9f2a3b6c7d8",
      .ad         = "",
      .plaintext  = "",
      .ciphertext = "",
      .tag        = "fea28c7f4633a83174705b980432e456" },
    { .name       = "Partial block plaintext, no AD",
      .key        = "2f8e4d7c3b9a5e1f8d2c6b4a9f3e7d5c1b8a6f4e3d2c9b5a8f7e6d4c3b2a1f9e",
      .nonce      = "7c3e9f5a1d8b4c6f2e9a5d7b3f8c1e4a",
      .ad         = "",
      .plaintext  = "55f00fcc339669aa55f00fcc339669aa",
      .ciphertext = "c0af6511c9e52e3b92c282cc25c7d206",
      .tag        = "bc12c1edf6f5eddebb3962c8818a5b37" },
    { .name       = "Empty plaintext with AD",
      .key        = "9f3e7d5c4b8a2f1e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e",
      .nonce      = "3d8c7f2a5b9e4c1f8a6d3b7e5c2f9a4d",
      .ad         = "394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2f30415263748",
      .plaintext  = "",
      .ciphertext = "",
      .tag        = "0589de2321d5051a01d9c0cb57bd6e07" },
    { .name       = "64-byte aligned plaintext",
      .key        = "6c8f2d5a9e3b7f4c1d8a5e9f3c7b2d6a4f8e1c9b5d3a7e2f4c8b6d9a1e5f3c7d",
      .nonce      = "9a5c7e3f1b8d4a6c2e9f5b7d3a8c1e6f",
      .ad         = "",
      .plaintext  = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      .ciphertext = "7a3f5a67195ad3edcacd701c21daa42399ffc3df4b5ad8cbd6d469da898072df"
                    "d023ac590dd7739ed03cb7d3a9f0909724c5b6104db357cf16c16d1276844719",
      .tag        = "2ab15f27c1ae33df473d19101ad74ba2" },
    { .name       = "Single byte plaintext",
      .key        = "7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a",
      .nonce      = "2e7c9f5d3b8a4c6f1e9b5d7a3f8c2e4a",
      .ad         = "",
      .plaintext  = "ff",
      .ciphertext = "99",
      .tag        = "536f86e61f2865e2fb67b7737b5c7fe8" },
    { .name       = "Unaligned AD and plaintext",
      .key        = "d810cee46b9251d96a2c86fa67dcca07483f8da2233cc8d51b33733d00840f70",
      .nonce      = "da88904c725d17d12fa81d7905971580",
      .ad         = "fd2e9ee751e796c63e4cefeb01c7d4e411c22824801a9670ca5213b67222e221"
                    "9ad7653c48fd9e922cc93b4e5c6aac33c51c23c825c4d0fc4b9697aaf92279a4"
                    "c835f02d52719d46da482f6e9c36cf480ab0a74d0857c0750f2719a906648f2b"
                    "1694e236",
      .plaintext  = "d20370a1080b3acee7de56245f881f32e71f8d59e135c4940ae3af21c353f199"
                    "e598e5922ad5f2f162a5af5df8c94c0839a52d9bd2c890173f713f88a4e68472"
                    "afdccdd37910471fe944fc7f470c2f360443931f107b9fbd12eef8dd0ab04fd9"
                    "4c0b6499ff8772ee122c00e242bc995df664a35b498a44eeb6c73ce5b73d625d"
                    "d780",
      .ciphertext = "b937e766299da18f43a242f2003483903f7767d841651f8b298d8a5146c648bf"
                    "681ba01aa251ae39b3aca17948d9714c0b2318a5d853ac90ab9949786b4eb08d"
                    "1ffe08565803c4dd8ca134c19f7b83a0bdc6fff1b13fd439ba77cc76dc7f1137"
                    "107ec41750cc8f83ff79e42ea7c1aa3490ec4c8371897d92d2ff3bfa80d27781"
                    "4e13",
      .tag        = "3b1451e2df72d96957952c585971301f" },
    { .name       = "Multi-chunk AD and plaintext",
      .key        = "95810241cd874a83f88143d42222c6e0e84e2e163943c95fbfc6d98c64f39f1e",
      .nonce      = "a6b5d5887ce3b50a1436548487b32894",
      .ad         = "03d3bf74cc337c30324991380a67f8e76d62bb55c6c43c98e5dc595ad3a85ab0"
                    "3b2d9da3db33f05f98a3dbc983adc82210df3c4b3a3126301c8652b167b8e089"
                    "b7cce0034b7bdd5fc4c38844af19ba7b18144df8bd77c75c83dbec773c0c37b5"
                    "c3ea41dd1a0cb5a0d72b08863fccc08c1cf1d2f4af841ec0cce05b9405f84a1d"
                    "827f4045361751682f4c708da2d5bd4b48955d66c36b81688f8ee59edf4b65ce"
                    "3ec7cf2887e46d890974e9bc9bb58754f5d8a200ccb380ab0fc789ca0309a3f7"
                    "3f6415837081d9d040faa7ad1d15db866b3216e50bb622dd22e281d8d391a37a"
                    "e661dddd0f018fa43b33b7a4f1fcb52f495f17e12ee4d2a0670d743818c82b17"
                    "77f5827352580fb13aba19ec42ba2706c4ab6c6a261f443ddb3a0ad8ea8ade67"
                    "ff691773cdec2222d6c98594f3ec5c1242251042e9e20641796b8428d7ebc7d1"
                    "ada9d4c4f253106f0a80275bed69ce3a06fea0515c27a622e5a61b0fc2388801"
                    "e5de00bf59c76239f202a244b2518aec7f1a156aac0cf195fe95b01228d505bf"
                    "16dfa3ff54a45c99c920590019f6eaa030a78e86d1c691715bb3bc8481a3f7ff"
                    "5a17ccc48ca325bd31cba2a8d82ff5e0ec4820c8dbaf7ccd34e0cd49cdf80bfa"
                    "3401265837006e8c38ec7a3120d00706dbb459075ea38b6418f209b22cec4dcb"
                    "3866c479a5f7b2ae576de30967a7210de2e5991a69de7f3071576260a5bf727d"
                    "cbf8cc3b7c79481d907e2734b3ed8762a319b3cb69ac0bb7deb35106359bbdd6"
                    "e19a2014c804dd7b896b62e5beaaf5080b43a3b8f55964cd88129f56d13d1b7a"
                    "92a698aeeaa79b7bc23d19ff451b34721dcbc2d9889a76248547feb44491e238"
                    "af35c6db24c4932798f1fa379bfd8190dfddb36938f69a3e58ba201d9c75218f"
                    "24bffd73857e2a6cd895742001e9b56b38bc8e19d7676ac4e7d32a8d7cdaaa90"
                    "7c996383eded17843953aa77eb1438ebf3b0dc548daf7921788dccb75ea939d3"
                    "2c60d449e20ea30e96335f20b35f110e5a1dd9b6fe54390efbae71feb03fe5f3"
                    "7f56365506a282061610e4370e88bd2aacbe836d0101f622920681d8e102bf16"
                    "b854dacdbf50acf245be3c15a4c4ef599a00940bd08c28f8308f30c1072478eb"
                    "85a98ec017fda19d58fb31d34017f94f46866cb270ba3f1e05ffc577f01b99d2"
                    "6072bc5bc2a343037292bb15614b9f800908a68ae99a274dc1e981cbf9313534"
                    "4d17247e52015b4f61880ef1dc69108807649effec11cce1f69e5244d3416868"
                    "149126da51772fc25cd087caa616deda3f69324ccda9dfe58545b7cb972c15d7"
                    "ec056968ef8b52a04cabcc679795f23a32454bd39c49a8c5ab09c4b9cb3a9a4e"
                    "ce021bb621beaa6cfa9d28d79e0f9e8d6241dcdca9dbae7a03a20685e234476d"
                    "6c1af825a0dca8fe9a0f45f900714c53da4e00b659d8a406d1462e918eaff72e"
                    "40a1d23bf707420a78afa8285afb117f",
      .plaintext  = HIAEX4_LARGE_MSG,
      .ciphertext = "3b431964f0dbc9551b52b0b59f53711ee2cbdc93afe43c293965dd084ed9104a"
                    "386bc5f6f078d964ddd58461644e1fc0167b2ba863400993a4084173d5bdd220"
                    "0df75e0aa249490c0448029ab77078cecc63ef91e742d43554f08073c93cb1d7"
                    "8992d21fa878d586040e1845e575fe7600dda77fc85a94ba9618ceec874c268c"
                    "8fb2568b7212de6b64e323e4a29a695e2d95abb53acef51c56e70105f55bed45"
                    "3fdaa327b732c527853df61a148c461067cc6402265f430c38bf697c4654b2c7"
                    "359f30664343bee90e527e0f612f53a684394b5bdb8e69440646f72f9247a088"
                    "f207877133666d5db7b58475c2d66d74c7f85245e9d94b5beac244cdddb3a3ad"
                    "aacc148d5fdee5fb39c340ed74346d2054be30124ab35b5640626630c9fcf441"
                    "cf890741ab48b3f3cb6b93f92a24c5e800e09dec639ec2383ce8e7a709805cf9"
                    "8ee54893e94863bdd23a46482142f60f28ce7598706a91e85452c66eac75d2df"
                    "404513832f49afc38b1c285cd6a0e2ccb30c73183e6eefe95e023108e9f94fcb"
                    "6c75b26b2f23d615bbd589e18a336ae25aeee4490ecc3a4095a85facfc471a87"
                    "2aeb033f413e5468054e74f8633cf26f22e788ddbe2aae6db8a7445f6df875bc"
                    "d5366e44065203b9f0f1b3828474645ab1cd420da9d3b8614fbd2c468dece59a"
                    "916caf643cf91cb3c6a35138996626ffc28009938a47801a08f1c02b12ce126d"
                    "2aaf62999755fc480647ed56f02ee1a0380a08fffb880ac899233e28ac44d666"
                    "d0677de3a154f2649ed5d732a29885c8bf977a8349f979952d1cd5f9e2984c66"
                    "613f70e8bc046e6b544960f096dc0a4d61fc3479965ae4ef0e8437dc4d32f202"
                    "27e68ce17c03db00456bc5006d93a81b5970e40e82aaea8acb1daa767f83991c"
                    "68a49b86a1204bcf5089eb886730fbad2cf993b334ea40ba05e152f99d7d4726"
                    "28b54b6b5192caaa66d5fde3141fd087913d02585b0cff9f825de283bbd2251d"
                    "341781ae264fdd011db1623b667499180e5fa6d3f686a3f62f9a0ed9c4cfbdb6"
                    "fec1a54f6970fd5b06e26e4b72a1cf8bf9c64df55742af95bb452453396fcda3"
                    "e41b911d3a9e23ecbc996c099be6512d93c311b28db5e8fd9ee6d1777939665c"
                    "854294c199d58d39c60262cb31f101018ec1462261639324d0567589fa3730af"
                    "ffef836c523b4ffef3ffa83447f16f664d25ad37d2264d814ff715c42bf0e515"
                    "a748579dc489873f6555e8688e65135307b672c89446c86390f092c6fd9042f6"
                    "2d0a09f2bc069e17a78a339a6e7e0af83d5c522fa1868c6c564c5562f077c649"
                    "e08f16900a77ee94f6d2c133de279d06e7ea0919dbd445358f3ad825ebfd53de"
                    "2cc14da39cd324511d981fac580a122842049d514b7fab7af838e5f6ef92ab7c"
                    "a4510c63d9ef2118772fca59914a0aabce69f46bd2f3425fa7ecd6a72444491c"
                    "35334bfef15e00c575e6841112323722e9fb347d33b0364be1c451307e694e8e"
                    "431b437bdaa1d4f97aae73530430263816a1f2bb0235297fee5bf3e63ecc3683"
                    "05058d4c8855408b599fdedeeff09e2e429228907d9f079f9911084ff043e408"
                    "744553d75daa8d1580a5c79b49585267bc01d877e2b0f7c8f421334da040f7ae"
                    "c8751d6c1233e3cf3f68a6609ac7c157f952d3383431f94a01ea64b12495b2d2"
                    "829bc64dd4722936d68ec9868539603f453be7f5ef091f167c21c51c8a9dac56"
                    "0a89bf708e391ebac24d3cec3818e07524b70e3e5a087161160f14cc290ac2d5"
                    "17bf8685acb5cd7a6a8c627536b47aab28f1beb7a940cbe178c05cb80be58acb"
                    "a9cd2bc789e13b724841ae38c54497f5fbd435416fb597542582c237732cf085"
                    "22ca9733fa8f44b4d1618a3b960f1077e962bc2cbfe4bb6b26dd0130d135c395"
                    "3272c9ad8609c20f88187510dcbc7e46c9ad925046d6aaff8e99ad3bf7ed83b4"
                    "8e6855d9ec9fd58d212e694c6bd8fa4a3fcd61ba030c285fd82d0a961e66bd11"
                    "e52346eac6d4312b5af735ac4d8a87bab34a968435e0826494bf9fddd090bc49"
                    "72409ffbd635a9299889b3e6b1846f87c60dc71c0c13d7a10aa0d4d8c4101834"
                    "6952639b87579f4a5cdf0b0b56c0b3e4c2ad91e435017cba7631ea6a5c492a70"
                    "924fead202a7675723a46c66c4d3dcffebad4bd095fff71cccca0c77302a105d"
                    "b459e5df180997e7d9e300454821de5f32a775405754c931f7c26d78525ec7f3"
                    "dba39d1b41c903f7b3eec44748501bed820848504d369f8cb421947436fcbcf0"
                    "ea849b0e4bb49325cc1d8f9686fe3a069f6d29ae5d0655646f6dd1d0956a1591"
                    "dc30f2b3548fb767ed250f81cc3558e17b2de2fb8eea1c128e86da1c1f9699d6"
                    "2b3090cd028e62ce531edd3f16b007ca44f545ea4510da8c713d56efc4615b88"
                    "5047e08a13624ff3887ea37f7889d7fb9e7ef0d93a42b164effed8a1ff403b8b"
                    "5575ad0c97adf230acbe0897664d239e2a85da4637dea927986b1b89be47903c"
                    "8b08a472a75d7a1277c47f09652a168db77f6d7a294506052caaa80a40c463bd"
                    "2913cff903b3794add062cb256fe57031d94f9ef9b80dbc0fc1dbb6108d7d310"
                    "ca43c37da9805881688b0145949ba68660fe729d1432db669efa56ef1e5c784a"
                    "7dbba2fbab60cf73d252e5b6973438935b6b43cb7de5830bdc12156183345380"
                    "ad2baf3661994bc9298e7d96d5cf57b2986403d57e857e451513ed2d9db6b240"
                    "d7ab8196f1c3b5574f378bd94e550177ca2cd8b8727feeb80ff4ae696a3fe5a1"
                    "1c3a0d9702bea9d58af34b1ea37a12eec3248fedff3a121181e825e826deafd7"
                    "306e366add70e98ee5fd46d00e26758cbb78a81a41d3c1b0538ca0e3f70266b4"
                    "fd4c8d46232a41ef0953248e1f0d98782f659eef6c810e1a20a32bfd2171fd6d"
                    "81139f29fd891cbb025053b2f4902d470debbf92cb44b0f2e477237a54a32db4"
                    "aa5f0337757bfde4b73efbef785b9214b4dec14c",
      .tag        = "d941c0e1fa9dfb5f53f29aa704b3a2d6" },
};

static const MacTestVector mac_test_vectors[] = {
    { .name  = "Empty data",
      .key   = "c833d7986c24087c5086d376a6a9a2619dea2b46d94a5c5fb5ad0a7a5cff1ccc",
      .nonce = "e401e08cb9a0da550659cdc79f7f0fa3",
      .data  = "",
      .tag   = "6f62f380b41270bb00297b58c0f04bee" },
    { .name  = "Unaligned data",
      .key   = "7e441249d18a5ee2d617af4065986474c8ed21c705630d0ed61a3366245eb990",
      .nonce = "0221e4502c7d9b59e6dfd57550225121",
      .data  = "a3a9ae3518847bb4f27ac0c155db9604fd2c4e00bc40d06a12d7a81556fde1b8"
               "d7ef3e4d91cb11c74da62e922ea10ad5f8e708dc0c54dc1432b5a3d647d98d3a"
               "2f",
      .tag   = "ac228af88fa27af3cf0b74f27357bcb8" },
    { .name  = "Multi-chunk data",
      .key   = "c0e4617ee06b6c420f64792ef7f0ef68ec1c4cdcf08c32c28d003a5d1bbeab4f",
      .nonce = "534d475386940bcd42ac34867e864ae9",
      .data  = HIAEX4_LARGE_MSG,
      .tag   = "635833511ab7363ee5ac6c0099938dd2" },
};

static size_t
unhex(uint8_t *out, const char *hex)
{
    const size_t len = strlen(hex) / 2;
    for (size_t i = 0; i < len; i++) {
        unsigned int b;
        sscanf(hex + 2 * i, "%2x", &b);
        out[i] = (uint8_t) b;
    }
    return len;
}

static uint8_t key[HIAEX4_KEYBYTES], nonce[HIAEX4_NONCEBYTES], tag[HIAEX4_MACBYTES];
static uint8_t out_tag[HIAEX4_MACBYTES], ad[MAX_LEN], pt[MAX_LEN], ct[MAX_LEN], out[MAX_LEN];

static int
stream_verify(const uint8_t *expected_tag, size_t len, size_t ad_len)
{
    HiAEx4_stream_state_t stream;

    HiAEx4_stream_init(&stream, key, nonce);
    HiAEx4_stream_absorb(&stream, ad, ad_len);
    HiAEx4_stream_decrypt(&stream, out, ct, len);

    return HiAEx4_stream_verify(&stream, expected_tag);
}

// The genuine tag must be accepted, and every single-bit corruption of it rejected
static int
check_stream_verify(size_t len, size_t ad_len)
{
    uint8_t bad_tag[HIAEX4_MACBYTES];

    if (stream_verify(tag, len, ad_len) != 0 || memcmp(out, pt, len) != 0) {
        return 0;
    }
    for (size_t bit = 0; bit < 8 * sizeof tag; bit++) {
        memcpy(bad_tag, tag, sizeof tag);
        bad_tag[bit / 8] ^= (uint8_t) (1U << (bit % 8));
        if (stream_verify(bad_tag, len, ad_len) != -1) {
            return 0;
        }
    }
    return 1;
}

static int
check_aead(const TestVector *tv)
{
    unhex(key, tv->key);
    unhex(nonce, tv->nonce);
    unhex(tag, tv->tag);
    unhex(ct, tv->ciphertext);
    const size_t ad_len = unhex(ad, tv->ad);
    const size_t len    = unhex(pt, tv->plaintext);

    HiAEx4_encrypt(key, nonce, pt, out, len, ad, ad_len, out_tag);
    if (memcmp(out, ct, len) != 0 || memcmp(out_tag, tag, sizeof tag) != 0) {
        return 0;
    }
    if (HiAEx4_decrypt(key, nonce, out, ct, len, ad, ad_len, tag) != 0 ||
        memcmp(out, pt, len) != 0) {
        return 0;
    }
    return check_stream_verify(len, ad_len);
}

static int
check_mac(const MacTestVector *tv)
{
    unhex(key, tv->key);
    unhex(nonce, tv->nonce);
    unhex(tag, tv->tag);
    const size_t len = unhex(pt, tv->data);

    HiAEx4_mac(key, nonce, pt, len, out_tag);
    return memcmp(out_tag, tag, sizeof tag) == 0;
}

int
main(void)
{
    // The implementation picked for this CPU, then the software one if it's a different one
    static const char *const impls[] = { NULL, "Software" };
    const char              *tested  = NULL;
    int                      passed = 0, failed = 0;

    for (size_t i = 0; i < sizeof impls / sizeof impls[0]; i++) {
        if (HiAEx4_force_implementation(impls[i]) != 0) {
            continue;
        }
        const char *name = HiAEx4_get_implementation_name();
        if (tested != NULL && strcmp(tested, name) == 0) {
            continue;
        }
        tested = name;
        for (size_t j = 0; j < sizeof test_vectors / sizeof test_vectors[0]; j++) {
            const int ok = check_aead(&test_vectors[j]);
            passed += ok;
            failed += !ok;
            if (!ok) {
                printf("FAILED [%s]: %s\n", name, test_vectors[j].name);
            }
        }
        for (size_t j = 0; j < sizeof mac_test_vectors / sizeof mac_test_vectors[0]; j++) {
            const int ok = check_mac(&mac_test_vectors[j]);
            passed += ok;
            failed += !ok;
            if (!ok) {
                printf("FAILED [%s]: %s\n", name, mac_test_vectors[j].name);
            }
        }
    }
    HiAEx4_force_implementation(NULL);
    printf("HiAEx4 test vectors: %d passed, %d failed\n", passed, failed);

    return failed != 0;
}
