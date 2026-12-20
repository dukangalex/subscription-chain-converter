// textchain.js — native text-format chain renderer for the VPS
// (Python) edition, extracted verbatim from the Cloudflare
// edition's worker.js (same project, subscription-chain-converter
// family) so the two editions render Surge / Loon / Quantumult X /
// V2Ray chain configs byte-identically. Driven by
// landing_server.py: JSON {target, entries, exits} of clash-style
// proxy objects on stdin, the assembled config on stdout.
"use strict";

const ENTRY_AUTO = "链式入口";
const EXIT_AUTO = "链式落地";
const ENTRY_AUTO_SUB = "链式入口-自动选择";
const EXIT_AUTO_SUB = "链式落地-自动选择";

const TEST_URL = "https://www.gstatic.com/generate_204";
const AUTO_GROUP = "自动测速";
const CHAIN_GROUP = "⛓ 链式代理";

function intOr(v, dflt) {
  if (!v) return dflt;
  const n = Number(v);
  if (Number.isNaN(n)) throw new Error("bad int");
  return Math.trunc(n);
}

function textToB64(s) {
  const bytes = _enc.encode(s);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function sniOf(node) {
  return node.servername || node.sni || "";
}

function wsHostOf(node) {
  const h = (node["ws-opts"] || {}).headers || {};
  return h.Host || h.host || "";
}

function wsPathOf(node) {
  return (node["ws-opts"] || {}).path || "";
}

function grpcNameOf(node) {
  return (node["grpc-opts"] || {})["grpc-service-name"] || "";
}

function netOf(node) {
  return String(node.network || "tcp").toLowerCase();
}

function realityOf(node) {
  return nonEmptyObj(node["reality-opts"]) ? node["reality-opts"] : null;
}


function txtName(name) {
  // Remarks in the INI-style formats: '=' breaks Surge's parser
  // (subconverter replaces it with '-') and ',' is the parameter
  // separator, so both are neutralized. References are built from the
  // same sanitized names, so groups and rules stay consistent.
  return String(name ?? "").replace(/=/g, "-").replace(/,/g, " ")
    .replace(/\s+/g, " ").trim();
}


// Region definitions mirrored from landing_server.py's
// REGION_DEFS / EXTRA_DEFS (themselves the HiClash script's),
// so text formats group regions exactly like clash/sing-box:
// geographic pairs in definition order, then rate / home
// pairs, then the catch-all 其他节点 pair. Strong-info names
// join no region; unmatched names collect into 其他节点.
const REGION_DEFS = [
  ["香港", new RegExp("🇭🇰|香港|\\bHKG?\\b|hong[\\s_-]*kong", "i")],
  ["台湾", new RegExp("🇹🇼|台湾|台北|高雄|新北|桃园|新竹|\\bTWN?\\b|taiwan|taipei|hinet", "i")],
  ["日本", new RegExp("🇯🇵|日本|\\bJPN?\\b|japan|tokyo|osaka|东京|大阪", "i")],
  ["韩国", new RegExp("🇰🇷|韩国|(?:^|[^A-Za-z])KR(?:$|[^A-Za-z])|korea|seoul|首尔", "i")],
  ["新加坡", new RegExp("🇸🇬|新加坡|狮城|\\bSGP?\\b|singapore", "i")],
  ["美国", new RegExp("🇺🇸|美国|(?:^|[^A-Za-z])US(?:$|[^A-Za-z])|(?:^|[^A-Za-z])USA(?:$|[^A-Za-z])|america|united[\\s_-]*states|los[\\s_-]*angeles|洛杉矶|san[\\s_-]*jose|圣何塞|纽约|new[\\s_-]*york|芝加哥|chicago|达拉斯|dallas|西雅图|seattle|硅谷|矽谷|silicon|迈阿密|miami|凤凰城|phoenix", "i")],
  ["英国", new RegExp("🇬🇧|英国|(?:^|[^A-Za-z0-9])GB(?:$|[^A-Za-z])|united[\\s_-]*kingdom|london|伦敦", "i")],
  ["德国", new RegExp("🇩🇪|德国|(?:^|[^A-Za-z])DE(?:$|[^A-Za-z])|germany|frankfurt|法兰克福", "i")],
  ["荷兰", new RegExp("🇳🇱|荷兰|(?:^|[^A-Za-z])NL(?:$|[^A-Za-z])|nether?lands|amsterdam|阿姆斯特丹", "i")],
  ["马来西亚", new RegExp("🇲🇾|马来西亚|(?:^|[^A-Za-z])MY(?:$|[^A-Za-z])|malaysia|kuala[\\s_-]*lumpur|吉隆坡", "i")],
  ["泰国", new RegExp("🇹🇭|泰国|(?:^|[^A-Za-z])TH(?:$|[^A-Za-z])|thailand|bangkok|曼谷", "i")],
  ["越南", new RegExp("🇻🇳|越南|(?:^|[^A-Za-z])VN(?:$|[^A-Za-z])|vietnam|hanoi|河内|ho[\\s_-]*chi[\\s_-]*minh|胡志明", "i")],
  ["菲律宾", new RegExp("🇵🇭|菲律宾|(?:^|[^A-Za-z])PH(?:$|[^A-Za-z])|philippines|manila|马尼拉", "i")],
  ["印尼", new RegExp("🇮🇩|印尼|印度尼西亚|(?:^|[^A-Za-z])ID(?:$|[^A-Za-z])|indonesia|jakarta|雅加达", "i")],
  ["印度", new RegExp("🇮🇳|印度|(?:^|[^A-Za-z])IN(?:$|[^A-Za-z])|india|mumbai|孟买|delhi|德里", "i")],
  ["澳大利亚", new RegExp("🇦🇺|澳大利亚|澳洲|(?:^|[^A-Za-z])AU(?:$|[^A-Za-z])|australia|sydney|悉尼|melbourne|墨尔本", "i")],
  ["法国", new RegExp("🇫🇷|法国|(?:^|[^A-Za-z])FR(?:$|[^A-Za-z])|france|paris|巴黎", "i")],
  ["俄罗斯", new RegExp("🇷🇺|俄罗斯|(?:^|[^A-Za-z])RU(?:$|[^A-Za-z])|russia|moscow|莫斯科", "i")],
  ["意大利", new RegExp("🇮🇹|意大利|(?:^|[^A-Za-z])IT(?:$|[^A-Za-z])|\\bitaly\\b|rome|罗马", "i")],
  ["加拿大", new RegExp("🇨🇦|加拿大|(?:^|[^A-Za-z])CA(?:$|[^A-Za-z])|canada|toronto|多伦多", "i")],
  ["阿根廷", new RegExp("🇦🇷|阿根廷|(?:^|[^A-Za-z])AR(?:$|[^A-Za-z])|argentina|buenos[\\s_-]*aires|布宜诺斯艾利斯", "i")],
  ["巴西", new RegExp("🇧🇷|巴西|(?:^|[^A-Za-z])BR(?:$|[^A-Za-z])|brazil|sao[\\s_-]*paulo|圣保罗", "i")],
  ["墨西哥", new RegExp("🇲🇽|墨西哥|(?:^|[^A-Za-z])MX(?:$|[^A-Za-z])|mexico", "i")],
  ["沙特阿拉伯", new RegExp("🇸🇦|沙特阿拉伯|沙特|(?:^|[^A-Za-z])SA(?:$|[^A-Za-z])|saudi[\\s_-]*arabia", "i")],
  ["南非", new RegExp("🇿🇦|南非|(?:^|[^A-Za-z])ZA(?:$|[^A-Za-z])|south[\\s_-]*africa|johannesburg|约翰内斯堡", "i")],
  ["土耳其", new RegExp("🇹🇷|土耳其|(?:^|[^A-Za-z])TR(?:$|[^A-Za-z])|turkey|istanbul|伊斯坦布尔", "i")],
  ["文莱", new RegExp("🇧🇳|文莱|(?:^|[^A-Za-z])BN(?:$|[^A-Za-z])|brunei", "i")],
  ["柬埔寨", new RegExp("🇰🇭|柬埔寨|(?:^|[^A-Za-z])KH(?:$|[^A-Za-z])|cambodia|phnom[\\s_-]*penh|金边", "i")],
  ["老挝", new RegExp("🇱🇦|老挝|(?:^|[^A-Za-z])LA(?:$|[^A-Za-z])|\\blaos\\b|vientiane|万象", "i")],
  ["缅甸", new RegExp("🇲🇲|缅甸|(?:^|[^A-Za-z])MM(?:$|[^A-Za-z])|myanmar|yangon|仰光", "i")],
  ["奥地利", new RegExp("🇦🇹|奥地利|(?:^|[^A-Za-z])AT(?:$|[^A-Za-z])|austria|vienna|维也纳", "i")],
  ["比利时", new RegExp("🇧🇪|比利时|(?:^|[^A-Za-z])BE(?:$|[^A-Za-z])|belgium|brussels|布鲁塞尔", "i")],
  ["保加利亚", new RegExp("🇧🇬|保加利亚|(?:^|[^A-Za-z])BG(?:$|[^A-Za-z])|bulgaria|sofia|索非亚", "i")],
  ["克罗地亚", new RegExp("🇭🇷|克罗地亚|(?:^|[^A-Za-z])HR(?:$|[^A-Za-z])|croatia", "i")],
  ["塞浦路斯", new RegExp("🇨🇾|塞浦路斯|(?:^|[^A-Za-z])CY(?:$|[^A-Za-z])|cyprus", "i")],
  ["捷克", new RegExp("🇨🇿|捷克|捷克共和国|(?:^|[^A-Za-z])CZ(?:$|[^A-Za-z])|czech|prague|布拉格", "i")],
  ["丹麦", new RegExp("🇩🇰|丹麦|(?:^|[^A-Za-z])DK(?:$|[^A-Za-z])|denmark|copenhagen|哥本哈根", "i")],
  ["爱沙尼亚", new RegExp("🇪🇪|爱沙尼亚|(?:^|[^A-Za-z])EE(?:$|[^A-Za-z])|estonia", "i")],
  ["芬兰", new RegExp("🇫🇮|芬兰|(?:^|[^A-Za-z])FI(?:$|[^A-Za-z])|finland|helsinki|赫尔辛基", "i")],
  ["希腊", new RegExp("🇬🇷|希腊|(?:^|[^A-Za-z])GR(?:$|[^A-Za-z])|greece|athens|雅典", "i")],
  ["匈牙利", new RegExp("🇭🇺|匈牙利|(?:^|[^A-Za-z])HU(?:$|[^A-Za-z])|hungary|budapest|布达佩斯", "i")],
  ["爱尔兰", new RegExp("🇮🇪|爱尔兰|(?:^|[^A-Za-z])IE(?:$|[^A-Za-z])|ireland|dublin|都柏林", "i")],
  ["拉脱维亚", new RegExp("🇱🇻|拉脱维亚|(?:^|[^A-Za-z])LV(?:$|[^A-Za-z])|latvia", "i")],
  ["立陶宛", new RegExp("🇱🇹|立陶宛|(?:^|[^A-Za-z])LT(?:$|[^A-Za-z])|lithuania", "i")],
  ["卢森堡", new RegExp("🇱🇺|卢森堡|(?:^|[^A-Za-z])LU(?:$|[^A-Za-z])|luxembourg", "i")],
  ["马耳他", new RegExp("🇲🇹|马耳他|(?:^|[^A-Za-z])MT(?:$|[^A-Za-z])|malta", "i")],
  ["波兰", new RegExp("🇵🇱|波兰|(?:^|[^A-Za-z])PL(?:$|[^A-Za-z])|poland|warsaw|华沙", "i")],
  ["葡萄牙", new RegExp("🇵🇹|葡萄牙|(?:^|[^A-Za-z])PT(?:$|[^A-Za-z])|portugal|lisbon|里斯本", "i")],
  ["罗马尼亚", new RegExp("🇷🇴|罗马尼亚|(?:^|[^A-Za-z])RO(?:$|[^A-Za-z])|romania|bucharest|布加勒斯特", "i")],
  ["斯洛伐克", new RegExp("🇸🇰|斯洛伐克|(?:^|[^A-Za-z])SK(?:$|[^A-Za-z])|slovakia", "i")],
  ["斯洛文尼亚", new RegExp("🇸🇮|斯洛文尼亚|(?:^|[^A-Za-z])SI(?:$|[^A-Za-z])|slovenia", "i")],
  ["西班牙", new RegExp("🇪🇸|西班牙|(?:^|[^A-Za-z])ES(?:$|[^A-Za-z])|\\bspain\\b|madrid|马德里", "i")],
  ["瑞典", new RegExp("🇸🇪|瑞典|(?:^|[^A-Za-z])SE(?:$|[^A-Za-z])|sweden|stockholm|斯德哥尔摩", "i")],
  ["阿尔及利亚", new RegExp("🇩🇿|阿尔及利亚|(?:^|[^A-Za-z])DZ(?:$|[^A-Za-z])|algeria", "i")],
  ["安哥拉", new RegExp("🇦🇴|安哥拉|(?:^|[^A-Za-z])AO(?:$|[^A-Za-z])|angola", "i")],
  ["贝宁", new RegExp("🇧🇯|贝宁|(?:^|[^A-Za-z])BJ(?:$|[^A-Za-z])|benin", "i")],
  ["博茨瓦纳", new RegExp("🇧🇼|博茨瓦纳|(?:^|[^A-Za-z])BW(?:$|[^A-Za-z])|botswana", "i")],
  ["布基纳法索", new RegExp("🇧🇫|布基纳法索|(?:^|[^A-Za-z])BF(?:$|[^A-Za-z])|burkina[\\s_-]*faso", "i")],
  ["布隆迪", new RegExp("🇧🇮|布隆迪|(?:^|[^A-Za-z])BI(?:$|[^A-Za-z])|burundi", "i")],
  ["佛得角", new RegExp("🇨🇻|佛得角|(?:^|[^A-Za-z])CV(?:$|[^A-Za-z])|cabo[\\s_-]*verde|cape[\\s_-]*verde", "i")],
  ["喀麦隆", new RegExp("🇨🇲|喀麦隆|(?:^|[^A-Za-z])CM(?:$|[^A-Za-z])|cameroon", "i")],
  ["中非共和国", new RegExp("🇨🇫|中非共和国|中非|(?<![A-Za-z0-9\\u3400-\\u9fff])CF(?![A-Za-z0-9\\u3400-\\u9fff])|central[\\s_-]*african", "i")],
  ["乍得", new RegExp("🇹🇩|乍得|(?:^|[^A-Za-z])TD(?:$|[^A-Za-z])|\\bchad\\b", "i")],
  ["科摩罗", new RegExp("🇰🇲|科摩罗|(?:^|[^A-Za-z])KM(?:$|[^A-Za-z])|comoros", "i")],
  ["刚果共和国", new RegExp("🇨🇬|刚果共和国|刚果（布）|(?:^|[^A-Za-z])CG(?:$|[^A-Za-z])|\\bcongo\\b", "i")],
  ["刚果民主共和国", new RegExp("🇨🇩|刚果民主共和国|刚果（金）|民主刚果|(?:^|[^A-Za-z])CD(?:$|[^A-Za-z])|dr[\\s_-]*congo|democratic[\\s_-]*republic[\\s_-]*of[\\s_-]*the[\\s_-]*congo", "i")],
  ["科特迪瓦", new RegExp("🇨🇮|科特迪瓦|象牙海岸|(?:^|[^A-Za-z])CI(?:$|[^A-Za-z])|cote[\\s_-]*d.ivoire|ivory[\\s_-]*coast", "i")],
  ["吉布提", new RegExp("🇩🇯|吉布提|(?:^|[^A-Za-z])DJ(?:$|[^A-Za-z])|djibouti", "i")],
  ["埃及", new RegExp("🇪🇬|埃及|(?:^|[^A-Za-z])EG(?:$|[^A-Za-z])|egypt|cairo|开罗", "i")],
  ["赤道几内亚", new RegExp("🇬🇶|赤道几内亚|(?:^|[^A-Za-z])GQ(?:$|[^A-Za-z])|equatorial[\\s_-]*guinea", "i")],
  ["厄立特里亚", new RegExp("🇪🇷|厄立特里亚|(?:^|[^A-Za-z])ER(?:$|[^A-Za-z])|eritrea", "i")],
  ["斯威士兰", new RegExp("🇸🇿|斯威士兰|埃斯瓦蒂尼|(?:^|[^A-Za-z])SZ(?:$|[^A-Za-z])|eswatini|swaziland", "i")],
  ["埃塞俄比亚", new RegExp("🇪🇹|埃塞俄比亚|(?:^|[^A-Za-z])ET(?:$|[^A-Za-z])|ethiopia", "i")],
  ["加蓬", new RegExp("🇬🇦|加蓬|(?:^|[^A-Za-z])GA(?:$|[^A-Za-z])|\\bgabon\\b", "i")],
  ["冈比亚", new RegExp("🇬🇲|冈比亚|(?:^|[^A-Za-z])GM(?:$|[^A-Za-z])|gambia", "i")],
  ["加纳", new RegExp("🇬🇭|加纳|(?:^|[^A-Za-z])GH(?:$|[^A-Za-z])|\\bghana\\b", "i")],
  ["几内亚", new RegExp("🇬🇳|几内亚|(?:^|[^A-Za-z])GN(?:$|[^A-Za-z])|\\bguinea\\b", "i")],
  ["几内亚比绍", new RegExp("🇬🇼|几内亚比绍|(?:^|[^A-Za-z])GW(?:$|[^A-Za-z])|guinea-bissau|guinea[\\s_-]*bissau", "i")],
  ["肯尼亚", new RegExp("🇰🇪|肯尼亚|(?:^|[^A-Za-z])KE(?:$|[^A-Za-z])|kenya|nairobi|内罗毕", "i")],
  ["莱索托", new RegExp("🇱🇸|莱索托|(?:^|[^A-Za-z])LS(?:$|[^A-Za-z])|lesotho", "i")],
  ["利比里亚", new RegExp("🇱🇷|利比里亚|(?:^|[^A-Za-z])LR(?:$|[^A-Za-z])|liberia", "i")],
  ["利比亚", new RegExp("🇱🇾|利比亚|(?:^|[^A-Za-z])LY(?:$|[^A-Za-z])|\\blibya\\b", "i")],
  ["马达加斯加", new RegExp("🇲🇬|马达加斯加|(?:^|[^A-Za-z])MG(?:$|[^A-Za-z])|madagascar", "i")],
  ["马拉维", new RegExp("🇲🇼|马拉维|(?:^|[^A-Za-z])MW(?:$|[^A-Za-z])|malawi", "i")],
  ["马里", new RegExp("🇲🇱|马里|(?:^|[^A-Za-z])ML(?:$|[^A-Za-z])|\\bmali\\b", "i")],
  ["毛里塔尼亚", new RegExp("🇲🇷|毛里塔尼亚|(?:^|[^A-Za-z])MR(?:$|[^A-Za-z])|mauritania", "i")],
  ["毛里求斯", new RegExp("🇲🇺|毛里求斯|(?:^|[^A-Za-z])MU(?:$|[^A-Za-z])|mauritius", "i")],
  ["摩洛哥", new RegExp("🇲🇦|摩洛哥|(?:^|[^A-Za-z])MA(?:$|[^A-Za-z])|morocco|casablanca|卡萨布兰卡", "i")],
  ["莫桑比克", new RegExp("🇲🇿|莫桑比克|(?:^|[^A-Za-z])MZ(?:$|[^A-Za-z])|mozambique", "i")],
  ["纳米比亚", new RegExp("🇳🇦|纳米比亚|(?:^|[^A-Za-z])NA(?:$|[^A-Za-z])|\\bnamibia\\b", "i")],
  ["尼日尔", new RegExp("🇳🇪|尼日尔|(?:^|[^A-Za-z])NE(?:$|[^A-Za-z])|\\bniger\\b", "i")],
  ["尼日利亚", new RegExp("🇳🇬|尼日利亚|(?:^|[^A-Za-z])NG(?:$|[^A-Za-z])|nigeria|lagos|拉各斯", "i")],
  ["卢旺达", new RegExp("🇷🇼|卢旺达|(?:^|[^A-Za-z])RW(?:$|[^A-Za-z])|rwanda", "i")],
  ["圣多美和普林西比", new RegExp("🇸🇹|圣多美和普林西比|(?:^|[^A-Za-z])ST(?:$|[^A-Za-z])|sao[\\s_-]*tome", "i")],
  ["塞内加尔", new RegExp("🇸🇳|塞内加尔|(?:^|[^A-Za-z])SN(?:$|[^A-Za-z])|senegal", "i")],
  ["塞舌尔", new RegExp("🇸🇨|塞舌尔|(?:^|[^A-Za-z])SC(?:$|[^A-Za-z])|seychelles", "i")],
  ["塞拉利昂", new RegExp("🇸🇱|塞拉利昂|(?:^|[^A-Za-z])SL(?:$|[^A-Za-z])|sierra[\\s_-]*leone", "i")],
  ["索马里", new RegExp("🇸🇴|索马里|(?:^|[^A-Za-z])SO(?:$|[^A-Za-z])|somalia", "i")],
  ["南苏丹", new RegExp("🇸🇸|南苏丹|(?<![A-Za-z0-9\\u3400-\\u9fff])SS(?![A-Za-z0-9\\u3400-\\u9fff])|south[\\s_-]*sudan", "i")],
  ["苏丹", new RegExp("🇸🇩|苏丹|(?:^|[^A-Za-z])SD(?:$|[^A-Za-z])|\\bsudan\\b", "i")],
  ["坦桑尼亚", new RegExp("🇹🇿|坦桑尼亚|(?:^|[^A-Za-z])TZ(?:$|[^A-Za-z])|tanzania", "i")],
  ["多哥", new RegExp("🇹🇬|多哥|(?:^|[^A-Za-z])TG(?:$|[^A-Za-z])|\\btogo\\b", "i")],
  ["突尼斯", new RegExp("🇹🇳|突尼斯|(?:^|[^A-Za-z])TN(?:$|[^A-Za-z])|tunisia", "i")],
  ["乌干达", new RegExp("🇺🇬|乌干达|(?:^|[^A-Za-z])UG(?:$|[^A-Za-z])|uganda", "i")],
  ["赞比亚", new RegExp("🇿🇲|赞比亚|(?:^|[^A-Za-z])ZM(?:$|[^A-Za-z])|zambia", "i")],
  ["津巴布韦", new RegExp("🇿🇼|津巴布韦|(?:^|[^A-Za-z])ZW(?:$|[^A-Za-z])|zimbabwe", "i")],
  ["阿富汗", new RegExp("🇦🇫|阿富汗|afghanistan", "i")],
  ["亚美尼亚", new RegExp("🇦🇲|亚美尼亚|armenia", "i")],
  ["阿塞拜疆", new RegExp("🇦🇿|阿塞拜疆|azerbaijan", "i")],
  ["巴林", new RegExp("🇧🇭|巴林|bahrain", "i")],
  ["孟加拉国", new RegExp("🇧🇩|孟加拉国|bangladesh", "i")],
  ["不丹", new RegExp("🇧🇹|不丹|bhutan", "i")],
  ["格鲁吉亚", new RegExp("🇬🇪|格鲁吉亚|georgia", "i")],
  ["伊朗", new RegExp("🇮🇷|伊朗|iran", "i")],
  ["伊拉克", new RegExp("🇮🇶|伊拉克|iraq", "i")],
  ["以色列", new RegExp("🇮🇱|以色列|israel", "i")],
  ["约旦", new RegExp("🇯🇴|约旦|jordan", "i")],
  ["哈萨克斯坦", new RegExp("🇰🇿|哈萨克斯坦|kazakhstan", "i")],
  ["科威特", new RegExp("🇰🇼|科威特|kuwait", "i")],
  ["吉尔吉斯斯坦", new RegExp("🇰🇬|吉尔吉斯斯坦|kyrgyzstan", "i")],
  ["黎巴嫩", new RegExp("🇱🇧|黎巴嫩|lebanon", "i")],
  ["马尔代夫", new RegExp("🇲🇻|马尔代夫|maldives", "i")],
  ["蒙古", new RegExp("🇲🇳|蒙古|mongolia", "i")],
  ["尼泊尔", new RegExp("🇳🇵|尼泊尔|nepal", "i")],
  ["朝鲜", new RegExp("🇰🇵|朝鲜|north[\\s_-]*korea|dprk", "i")],
  ["阿曼", new RegExp("🇴🇲|阿曼|oman", "i")],
  ["巴基斯坦", new RegExp("🇵🇰|巴基斯坦|pakistan", "i")],
  ["巴勒斯坦", new RegExp("🇵🇸|巴勒斯坦|palestine|west[\\s_-]*bank|gaza", "i")],
  ["卡塔尔", new RegExp("🇶🇦|卡塔尔|qatar", "i")],
  ["斯里兰卡", new RegExp("🇱🇰|斯里兰卡|sri[\\s_-]*lanka", "i")],
  ["叙利亚", new RegExp("🇸🇾|叙利亚|syria", "i")],
  ["塔吉克斯坦", new RegExp("🇹🇯|塔吉克斯坦|tajikistan", "i")],
  ["东帝汶", new RegExp("🇹🇱|东帝汶|timor[\\s_-]*leste|east[\\s_-]*timor", "i")],
  ["土库曼斯坦", new RegExp("🇹🇲|土库曼斯坦|turkmenistan", "i")],
  ["阿联酋", new RegExp("🇦🇪|阿联酋|迪拜|阿布扎比|dubai|abu[s_-]*dhabi|uae|united[\\s_-]*arab[\\s_-]*emirates", "i")],
  ["乌兹别克斯坦", new RegExp("🇺🇿|乌兹别克斯坦|uzbekistan", "i")],
  ["也门", new RegExp("🇾🇪|也门|yemen", "i")],
  ["澳门", new RegExp("🇲🇴|澳门|macau|macao", "i")],
  ["阿尔巴尼亚", new RegExp("🇦🇱|阿尔巴尼亚|albania", "i")],
  ["安道尔", new RegExp("🇦🇩|安道尔|andorra", "i")],
  ["白俄罗斯", new RegExp("🇧🇾|白俄罗斯|belarus", "i")],
  ["波斯尼亚和黑塞哥维那", new RegExp("🇧🇦|波斯尼亚和黑塞哥维那|bosnia|bosnia[\\s_-]*and[\\s_-]*herzegovina", "i")],
  ["冰岛", new RegExp("🇮🇸|冰岛|iceland", "i")],
  ["列支敦士登", new RegExp("🇱🇮|列支敦士登|liechtenstein", "i")],
  ["摩尔多瓦", new RegExp("🇲🇩|摩尔多瓦|moldova", "i")],
  ["摩纳哥", new RegExp("🇲🇨|摩纳哥|monaco", "i")],
  ["黑山", new RegExp("🇲🇪|黑山|montenegro", "i")],
  ["北马其顿", new RegExp("🇲🇰|北马其顿|north[\\s_-]*macedonia|macedonia", "i")],
  ["挪威", new RegExp("🇳🇴|挪威|norway", "i")],
  ["圣马力诺", new RegExp("🇸🇲|圣马力诺|san[\\s_-]*marino", "i")],
  ["塞尔维亚", new RegExp("🇷🇸|塞尔维亚|serbia", "i")],
  ["瑞士", new RegExp("🇨🇭|瑞士|switzerland", "i")],
  ["乌克兰", new RegExp("🇺🇦|乌克兰|ukraine", "i")],
  ["梵蒂冈", new RegExp("🇻🇦|梵蒂冈|vatican", "i")],
  ["科索沃", new RegExp("🇽🇰|科索沃|kosovo", "i")],
  ["巴哈马", new RegExp("🇧🇸|巴哈马|bahamas", "i")],
  ["巴巴多斯", new RegExp("🇧🇧|巴巴多斯|barbados", "i")],
  ["伯利兹", new RegExp("🇧🇿|伯利兹|belize", "i")],
  ["哥斯达黎加", new RegExp("🇨🇷|哥斯达黎加|costa[\\s_-]*rica", "i")],
  ["古巴", new RegExp("🇨🇺|古巴|cuba", "i")],
  ["多米尼克", new RegExp("🇩🇲|多米尼克|dominica", "i")],
  ["多米尼加", new RegExp("🇩🇴|多米尼加|dominican[\\s_-]*republic|dominican", "i")],
  ["萨尔瓦多", new RegExp("🇸🇻|萨尔瓦多|el[\\s_-]*salvador", "i")],
  ["格林纳达", new RegExp("🇬🇩|格林纳达|grenada", "i")],
  ["危地马拉", new RegExp("🇬🇹|危地马拉|guatemala", "i")],
  ["海地", new RegExp("🇭🇹|海地|haiti", "i")],
  ["洪都拉斯", new RegExp("🇭🇳|洪都拉斯|honduras", "i")],
  ["牙买加", new RegExp("🇯🇲|牙买加|jamaica", "i")],
  ["尼加拉瓜", new RegExp("🇳🇮|尼加拉瓜|nicaragua", "i")],
  ["巴拿马", new RegExp("🇵🇦|巴拿马|panama", "i")],
  ["圣基茨和尼维斯", new RegExp("🇰🇳|圣基茨和尼维斯|saint[\\s_-]*kitts|st[\\s_-]*kitts", "i")],
  ["圣卢西亚", new RegExp("🇱🇨|圣卢西亚|saint[\\s_-]*lucia|st[\\s_-]*lucia", "i")],
  ["圣文森特和格林纳丁斯", new RegExp("🇻🇨|圣文森特和格林纳丁斯|saint[\\s_-]*vincent|st[\\s_-]*vincent", "i")],
  ["特立尼达和多巴哥", new RegExp("🇹🇹|特立尼达和多巴哥|trinidad[\\s_-]*and[\\s_-]*tobago", "i")],
  ["安提瓜和巴布达", new RegExp("🇦🇬|安提瓜和巴布达|antigua[\\s_-]*and[\\s_-]*barbuda", "i")],
  ["哥伦比亚", new RegExp("🇨🇴|哥伦比亚|波哥大|麦德林|(?:^|[^A-Za-z])CO(?:$|[^A-Za-z])|bogot[aá]|medellin|colombia", "i")],
  ["智利", new RegExp("🇨🇱|智利|chile", "i")],
  ["秘鲁", new RegExp("🇵🇪|秘鲁|peru", "i")],
  ["乌拉圭", new RegExp("🇺🇾|乌拉圭|uruguay", "i")],
  ["巴拉圭", new RegExp("🇵🇾|巴拉圭|paraguay", "i")],
  ["玻利维亚", new RegExp("🇧🇴|玻利维亚|bolivia", "i")],
  ["厄瓜多尔", new RegExp("🇪🇨|厄瓜多尔|ecuador", "i")],
  ["委内瑞拉", new RegExp("🇻🇪|委内瑞拉|venezuela", "i")],
  ["圭亚那", new RegExp("🇬🇾|圭亚那|guyana", "i")],
  ["苏里南", new RegExp("🇸🇷|苏里南|suriname", "i")],
  ["新西兰", new RegExp("🇳🇿|新西兰|new[\\s_-]*zealand|auckland|奥克兰|wellington|惠灵顿", "i")],
  ["斐济", new RegExp("🇫🇯|斐济|fiji", "i")],
  ["巴布亚新几内亚", new RegExp("🇵🇬|巴布亚新几内亚|papua[\\s_-]*new[\\s_-]*guinea", "i")],
  ["所罗门群岛", new RegExp("🇸🇧|所罗门群岛|solomon[\\s_-]*islands", "i")],
  ["瓦努阿图", new RegExp("🇻🇺|瓦努阿图|vanuatu", "i")],
  ["萨摩亚", new RegExp("🇼🇸|萨摩亚|samoa", "i")],
  ["汤加", new RegExp("🇹🇴|汤加|tonga", "i")],
  ["基里巴斯", new RegExp("🇰🇮|基里巴斯|kiribati", "i")],
  ["图瓦卢", new RegExp("🇹🇻|图瓦卢|tuvalu", "i")],
  ["瑙鲁", new RegExp("🇳🇷|瑙鲁|nauru", "i")],
  ["帕劳", new RegExp("🇵🇼|帕劳|palau", "i")],
  ["马绍尔群岛", new RegExp("🇲🇭|马绍尔群岛|marshall[\\s_-]*islands", "i")],
  ["密克罗尼西亚", new RegExp("🇫🇲|密克罗尼西亚|micronesia|federated[\\s_-]*states[\\s_-]*of[\\s_-]*micronesia", "i")],
  ["关岛", new RegExp("🇬🇺|关岛|guam", "i")],
  ["波多黎各", new RegExp("🇵🇷|波多黎各|puerto[\\s_-]*rico", "i")],
  ["百慕大", new RegExp("🇧🇲|百慕大|bermuda", "i")],
  ["格陵兰", new RegExp("🇬🇱|格陵兰|greenland", "i")],
  ["库拉索", new RegExp("🇨🇼|库拉索|curacao|curaçao", "i")],
  ["阿鲁巴", new RegExp("🇦🇼|阿鲁巴|aruba", "i")],
  ["开曼群岛", new RegExp("🇰🇾|开曼群岛|cayman[\\s_-]*islands", "i")],
  ["英属维尔京群岛", new RegExp("🇻🇬|英属维尔京群岛|british[\\s_-]*virgin[\\s_-]*islands", "i")],
  ["美属维尔京群岛", new RegExp("🇻🇮|美属维尔京群岛|us[\\s_-]*virgin[\\s_-]*islands|u\\.s\\.[\\s_-]*virgin[\\s_-]*islands", "i")],
  ["新喀里多尼亚", new RegExp("🇳🇨|新喀里多尼亚|new[\\s_-]*caledonia", "i")],
  ["法属波利尼西亚", new RegExp("🇵🇫|法属波利尼西亚|french[\\s_-]*polynesia", "i")],
  ["库克群岛", new RegExp("🇨🇰|库克群岛|cook[\\s_-]*islands", "i")],
  ["纽埃", new RegExp("🇳🇺|纽埃|niue", "i")],
];
const EXTRA_DEFS = [
  ["低倍率节点", new RegExp("^(?!.*(?:剩|期)).*(?:(?<!\\d)0\\.[0-5]|(?<=[ \\[\\(|｜丨∣┃\\-‐–—−－﹣])0[*×✕✖⨯⨉x倍])|(?:(?<=[ \\[\\(|｜丨∣┃\\-‐–—−－﹣])[*×✕✖⨯⨉x]0(?=[ \\)\\]]|倍|$))|^(?!.*(?:客户端|软件)).*下载|低倍|免费|(?<![A-Za-z])free(?![A-Za-z])", "i")],
  ["高倍率节点", new RegExp("(?<=[ \\[\\(|｜丨∣┃\\-‐–—−－﹣])((?:[*×✕✖⨯⨉x]\\s*(?:[2-9]\\d*|[1-9]\\d+)(?:\\.\\d+)?)|(?:(?<![\\d.])(?:[2-9]\\d*|[1-9]\\d+)(?:\\.\\d+)?\\s*(?:倍|[*×✕✖⨯⨉x])))", "i")],
  ["家宽节点", new RegExp("家宽|住宅|原生\\s*IP|家庭宽带|\\bISP\\b|\\bRES\\b|residential", "i")],
];
const STRONG_INFO_RE = new RegExp("剩余|已用|距离下次|下次重置|套餐|到期|过期|官网|官址|客服|订阅|工单|邮箱|网址|流量\\s*[:：]|traffic\\s*[:：]|\\bexpire\\b|\\bhttps?://|t\\.me/", "i");
const TRAD2SIMP = {"灣": "湾", "國": "国", "臺": "台", "東": "东", "島": "岛", "亞": "亚", "倫": "伦", "蘭": "兰", "馬": "马", "賓": "宾", "紐": "纽", "約": "约", "達": "达", "磯": "矶", "聖": "圣", "門": "门", "韓": "韩", "羅": "罗", "蘇": "苏", "聯": "联", "愛": "爱", "爾": "尔", "烏": "乌", "薩": "萨", "華": "华", "頓": "顿", "維": "维", "緬": "缅", "廣": "广"};

const _TRAD_RE = new RegExp("[" + Object.keys(TRAD2SIMP).join("") + "]", "g");

function foldTrad(text) {
  return String(text).replace(_TRAD_RE, (ch) => TRAD2SIMP[ch]);
}

function matchedRegions(name) {
  const text = foldTrad(name);
  let hits = [];
  REGION_DEFS.forEach(([rname, re], i) => {
    const m = text.match(re);
    if (m) {
      // UTF-16 code-unit length (m[0].length), the CF edition's
      //口径: a flag emoji counts 4, not 2 code points.
      hits.push([i, m[0].length, m[0]]);
    }
  });
  // Bare SS / CF are protocol / CDN labels far more often than
  // South Sudan / Central African Republic: a code-only hit for
  // those two regions never joins a real region hit.
  const codeOnly = ([i, , matched]) =>
    (REGION_DEFS[i][0] === "南苏丹" ||
     REGION_DEFS[i][0] === "中非共和国") &&
    ["SS", "CF"].includes(matched.toUpperCase());
  if (hits.some((h) => !codeOnly(h))) {
    hits = hits.filter((h) => !codeOnly(h));
  }
  const best = hits.reduce((a, [, len]) => Math.max(a, len), -1);
  const geo = hits.filter(([, len]) => len === best).map(([i]) => i);
  const extras = [];
  EXTRA_DEFS.forEach(([, re], i) => {
    if (re.test(text)) extras.push(i);
  });
  return [geo, extras];
}

function regionPlan(names) {
  const buckets = new Map();
  const matched = new Set();
  const add = (key, n) => {
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(n);
  };
  for (const n of names) {
    if (STRONG_INFO_RE.test(n)) continue;
    const [geo, extras] = matchedRegions(n);
    for (const i of geo) add("g" + i, n);
    for (const i of extras) add("x" + i, n);
    if (geo.length) matched.add(n);
  }
  const pairs = [];
  REGION_DEFS.forEach(([rname], i) => {
    if (buckets.has("g" + i)) {
      pairs.push({ name: rname, members: buckets.get("g" + i) });
    }
  });
  EXTRA_DEFS.forEach(([xname], i) => {
    if (buckets.has("x" + i)) {
      pairs.push({ name: xname, members: buckets.get("x" + i) });
    }
  });
  const other = names.filter(
    (n) => !matched.has(n) && !STRONG_INFO_RE.test(n));
  if (other.length) pairs.push({ name: "其他节点", members: other });
  return {
    pairs,
    selectNames: pairs.map((q) => q.name),
    pairNames: pairs.flatMap((q) => [q.name + "-自动选择", q.name]),
  };
}

// Entry names keep their original form; exit names carry the
// chain marker "⛓/ " (AngelaMihomo overlay prefix, 2026-12-14).
// Plain builds (entryPairs null) stay unmarked. Names are judged
// after txtName cleaning: entries claim first, a colliding exit
// (or a name shadowing a group / reserved name) gains a " (2)",
// " (3)", ... suffix after the marker.
const TEXT_RESERVED_NAMES = new Set([
  "Proxy", "DIRECT", "REJECT", AUTO_GROUP, CHAIN_GROUP,
  ENTRY_AUTO, EXIT_AUTO, ENTRY_AUTO_SUB, EXIT_AUTO_SUB,
  "其他节点", "其他节点-自动选择",
  ...REGION_DEFS.flatMap(([n]) => [n, n + "-自动选择"]),
  ...EXTRA_DEFS.flatMap(([n]) => [n, n + "-自动选择"]),
]);

function dedupeTextPairs(entryPairs, exitPairs) {
  const used = new Set(TEXT_RESERVED_NAMES);
  const claim = (pair) => {
    const base = pair.name || "节点";
    let name = base;
    let i = 2;
    while (used.has(name)) {
      name = `${base} (${i})`;
      i += 1;
    }
    used.add(name);
    pair.name = name;
  };
  for (const p of entryPairs || []) claim(p);
  for (const p of exitPairs || []) {
    if (entryPairs && p.name && !p.name.startsWith("⛓/ ")) {
      p.name = "⛓/ " + p.name;
    }
    claim(p);
  }
}


// Inverse of the applyTransport extra mapping, for share links:
// rebuilds the "extra" JSON (xmux reuse settings + the padding
// feature fields) from the node's xhttp-opts.
function xmuxExtraOf(node) {
  const xh = node["xhttp-opts"] || {};
  const out = {};
  const rs = xh["reuse-settings"];
  if (rs) {
    const XMUX_MAP = [
      ["max-connections", "maxConnections"],
      ["max-concurrency", "maxConcurrency"],
      ["c-max-reuse-times", "cMaxReuseTimes"],
      ["h-max-request-times", "hMaxRequestTimes"],
      ["h-max-reusable-secs", "hMaxReusableSecs"],
      ["h-keep-alive-period", "hKeepAlivePeriod"],
    ];
    const xm = {};
    for (const [src, dst] of XMUX_MAP) {
      if (rs[src] !== undefined) xm[dst] = rs[src];
    }
    if (Object.keys(xm).length) out.xmux = xm;
  }
  if (xh["max-receive-buffer-per-stream"] !== undefined) {
    out.maxReceiveBufferPerStream = xh["max-receive-buffer-per-stream"];
  }
  const dl = xh["download-settings"];
  if (dl && typeof dl === "object") {
    const ds = {};
    if (dl["max-receive-buffer-per-stream"] !== undefined) {
      ds.maxReceiveBufferPerStream = dl["max-receive-buffer-per-stream"];
    }
    if (dl.path) ds.path = dl.path;
    if (dl.host) ds.host = dl.host;
    if (dl.headers) ds.headers = dl.headers;
    if (Object.keys(ds).length) out.downloadSettings = ds;
  }
  if (xh["x-padding-obfs-mode"]) out.xPaddingObfsMode = true;
  if (xh["x-padding-key"]) out.xPaddingKey = xh["x-padding-key"];
  if (xh["x-padding-header"]) out.xPaddingHeader = xh["x-padding-header"];
  if (xh["x-padding-placement"]) out.xPaddingPlacement = xh["x-padding-placement"];
  if (xh["x-padding-method"]) out.xPaddingMethod = xh["x-padding-method"];
  return Object.keys(out).length ? JSON.stringify(out) : "";
}


// WireGuard helpers (nodes arrive normalized from landing_server.py:
// reserved is a byte array, _addresses/_dns carry the CIDR/DNS lists).
function wgPeersOf(node) {
  const raw = Array.isArray(node.peers) && node.peers.length
    ? node.peers : [node];
  return raw.map((pr) => {
    const peer = {
      server: pr.server, port: toPort(pr.port, 51820),
      "public-key": pr["public-key"] || "",
    };
    if (pr["pre-shared-key"]) peer["pre-shared-key"] = pr["pre-shared-key"];
    const allowed = pr["allowed-ips"] || node["allowed-ips"];
    peer["allowed-ips"] = Array.isArray(allowed) && allowed.length
      ? allowed.map(String)
      : ["0.0.0.0/0", ...(node.ipv6 ? ["::/0"] : [])];
    const res = pr.reserved ?? node.reserved;
    if (Array.isArray(res) && res.length === 3) peer.reserved = res;
    const ka = intOr(pr["persistent-keepalive"] ??
      node["persistent-keepalive"], 0);
    if (ka > 0) peer["persistent-keepalive"] = ka;
    return peer;
  });
}
function surgeWgSection(node, secName) {
  const lines = [`[WireGuard ${secName}]`,
    `private-key = ${node["private-key"] || ""}`];
  if (node.ip) lines.push(`self-ip = ${node.ip}`);
  if (node.ipv6) lines.push(`self-ip-v6 = ${node.ipv6}`);
  const dns = node._dns || node.dns;
  if (Array.isArray(dns) && dns.length) {
    lines.push(`dns-server = ${dns.join(", ")}`);
  }
  if (node.mtu) lines.push(`mtu = ${node.mtu}`);
  for (const pr of wgPeersOf(node)) {
    const bits = [`public-key = ${pr["public-key"]}`,
      `allowed-ips = "${pr["allowed-ips"].join(", ")}"`,
      `endpoint = ${urlHost(String(pr.server))}:${pr.port}`];
    if (pr["pre-shared-key"]) {
      bits.push(`preshared-key = ${pr["pre-shared-key"]}`);
    }
    if (pr.reserved) bits.push(`client-id = ${pr.reserved.join("/")}`);
    if (pr["persistent-keepalive"]) {
      bits.push(`keepalive = ${pr["persistent-keepalive"]}`);
    }
    lines.push(`peer = (${bits.join(", ")})`);
  }
  return lines.join("\n");
}

function nodeToShareLink(node) {
  const t = nodeType(node);
  const host = urlHost(hostOf(node));
  const port = portOf(node);
  const frag = "#" + encodeURIComponent(String(node.name || t));
  const sni = sniOf(node);
  const scv = node["skip-cert-verify"] === true;
  const net = netOf(node);
  const q = (pairs) => {
    const p = pairs.filter(([, v]) => v !== "" && v !== undefined &&
      v !== null);
    return p.length
      ? "?" + p.map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&")
      : "";
  };
  if (t === "ss" || t === "shadowsocks") {
    // SIP022: 2022 methods must use plain method:password userinfo
    // (password percent-encoded), never base64.
    const cipher = node.cipher || "aes-256-gcm";
    const cred = cipher.startsWith("2022-")
      ? `${cipher}:${encodeURIComponent(node.password || "")}`
      : b64UrlText(`${cipher}:${node.password || ""}`);
    const plugin = ssPluginSip002(node);
    return `ss://${cred}@${host}:${port}` +
      (plugin ? "/?plugin=" + encodeURIComponent(plugin) : "") + frag;
  }
  if (t === "vmess") {
    const doc = {
      v: "2", ps: String(node.name || "vmess"), add: hostOf(node),
      port: String(port), id: node.uuid || "",
      aid: String(intOr(node.alterId, 0)),
      scy: node.cipher || "auto", net, type: "none",
      host: wsHostOf(node), path: wsPathOf(node),
      tls: node.tls ? "tls" : "",
    };
    if (net === "grpc") doc.path = grpcNameOf(node);
    if (sni) doc.sni = sni;
    if (Array.isArray(node.alpn) && node.alpn.length) {
      doc.alpn = node.alpn.join(",");
    }
    if (node["client-fingerprint"]) doc.fp = node["client-fingerprint"];
    return "vmess://" + textToB64(JSON.stringify(doc));
  }
  if (t === "vless") {
    const ro = realityOf(node);
    const xh = net === "xhttp" ? (node["xhttp-opts"] || {}) : {};
    return `vless://${node.uuid || ""}@${host}:${port}` + q([
      ["encryption", "none"],
      ["security", ro ? "reality" : node.tls ? "tls" : "none"],
      ["sni", sni], ["fp", node["client-fingerprint"] || ""],
      ["pbk", ro ? ro["public-key"] || "" : ""],
      ["sid", ro ? ro["short-id"] || "" : ""],
      ["flow", node.flow || ""], ["type", net],
      ["host", net === "xhttp" ? (xh.host || "") : wsHostOf(node)],
      ["path", net === "xhttp" ? (xh.path || "") : wsPathOf(node)],
      ["mode", net === "xhttp" ? (xh.mode || "") : ""],
      ["extra", net === "xhttp" ? xmuxExtraOf(node) : ""],
      ["alpn", net === "xhttp" && Array.isArray(node.alpn) ? node.alpn.join(",") : ""],
      ["serviceName", net === "grpc" ? grpcNameOf(node) : ""],
      ["allowInsecure", scv ? "1" : ""],
    ]) + frag;
  }
  if (t === "trojan") {
    const xh = net === "xhttp" ? (node["xhttp-opts"] || {}) : {};
    return `trojan://${encodeURIComponent(node.password || "")}` +
      `@${host}:${port}` + q([
        ["sni", sni], ["type", net],
        ["host", net === "xhttp" ? (xh.host || "") : wsHostOf(node)],
        ["path", net === "xhttp" ? (xh.path || "") : wsPathOf(node)],
        ["mode", net === "xhttp" ? (xh.mode || "") : ""],
        ["extra", net === "xhttp" ? xmuxExtraOf(node) : ""],
        ["alpn", net === "xhttp" && Array.isArray(node.alpn) ? node.alpn.join(",") : ""],
        ["serviceName", net === "grpc" ? grpcNameOf(node) : ""],
        ["allowInsecure", scv ? "1" : ""],
      ]) + frag;
  }
  if (t === "hysteria2") {
    return `hysteria2://${encodeURIComponent(node.password || "")}` +
      `@${host}:${port}` + q([
        ["sni", sni], ["obfs", node.obfs || ""],
        ["obfs-password", node["obfs-password"] || ""],
        ["insecure", scv ? "1" : ""],
      ]) + frag;
  }
  if (t === "tuic") {
    return `tuic://${node.uuid || ""}:` +
      `${encodeURIComponent(node.password || "")}@${host}:${port}` + q([
        ["sni", sni],
        ["alpn", Array.isArray(node.alpn) ? node.alpn.join(",") : ""],
        ["congestion_control", node["congestion-controller"] || ""],
        ["udp_relay_mode", node["udp-relay-mode"] || ""],
        ["allowInsecure", scv ? "1" : ""],
      ]) + frag;
  }
  if (t === "anytls") {
    return `anytls://${encodeURIComponent(node.password || "")}` +
      `@${host}:${port}` + q([
        ["sni", sni], ["insecure", scv ? "1" : ""],
      ]) + frag;
  }
  if (t === "http") {
    const auth = node.username
      ? encodeURIComponent(String(node.username)) +
        (node.password
          ? ":" + encodeURIComponent(String(node.password)) : "") + "@"
      : "";
    return `${node.tls ? "https" : "http"}://${auth}${host}:${port}` + frag;
  }
  if (t === "wireguard") {
    // Community wireguard:// form (Surge/v2rayN parameter set).
    const addrs = node._addresses && node._addresses.length
      ? node._addresses
      : [node.ip ? `${node.ip}/32` : "",
         node.ipv6 ? `${node.ipv6}/128` : ""].filter(Boolean);
    const dns = node._dns || node.dns;
    return `wireguard://${encodeURIComponent(node["private-key"] || "")}` +
      `@${host}:${portOf(node)}` + q([
        ["publickey", node["public-key"] || ""],
        ["address", addrs.join(",")],
        ["presharedkey", node["pre-shared-key"] || ""],
        ["reserved", Array.isArray(node.reserved)
          ? node.reserved.join(",") : ""],
        ["mtu", node.mtu || ""],
        ["dns", Array.isArray(dns) ? dns.join(",") : ""],
        ["keepalive", node["persistent-keepalive"] || ""],
        ["allowedips", Array.isArray(node["allowed-ips"]) &&
          node["allowed-ips"].join(",") !== "0.0.0.0/0,::/0" &&
          node["allowed-ips"].join(",") !== "0.0.0.0/0"
          ? node["allowed-ips"].join(",") : ""],
      ]) + frag;
  }
  // snell, ssr, socks5, masque, ... have no standard share link;
  // skip rather than emit something no client can import.
  return null;
}

function surgeEmit(node) {
  const t = nodeType(node);
  const host = hostOf(node);
  const port = portOf(node);
  const sni = sniOf(node);
  const scv = node["skip-cert-verify"] === true;
  const net = netOf(node);
  const parts = [];
  const wsParams = () => {
    parts.push("ws=true");
    const p = wsPathOf(node);
    if (p) parts.push("ws-path=" + p);
    const h = wsHostOf(node);
    if (h) parts.push("ws-headers=Host:" + h);
  };
  if (t === "ss" || t === "shadowsocks") {
    parts.push("ss", host, String(port),
      "encrypt-method=" + (node.cipher || "aes-256-gcm"),
      "password=" + (node.password || ""));
    const pl = String(node.plugin || "");
    const o = node["plugin-opts"] || {};
    if (pl === "obfs") {
      parts.push("obfs=" + (o.mode || "http"));
      if (o.host) parts.push("obfs-host=" + o.host);
    } else if (pl) {
      return null; // v2ray-plugin & friends: Surge cannot express them
    }
  } else if (t === "vmess") {
    if (net !== "tcp" && net !== "ws") return null;
    parts.push("vmess", host, String(port),
      "username=" + (node.uuid || ""),
      "tls=" + (node.tls ? "true" : "false"),
      "vmess-aead=" + (intOr(node.alterId, 0) === 0 ? "true" : "false"));
    if (net === "ws") wsParams();
    const effSni = sni || wsHostOf(node);
    if (node.tls && effSni) parts.push("sni=" + effSni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "trojan") {
    if (net !== "tcp" && net !== "ws") return null;
    parts.push("trojan", host, String(port),
      "password=" + (node.password || ""));
    if (net === "ws") wsParams();
    const effSni = sni || wsHostOf(node);
    if (effSni) parts.push("sni=" + effSni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "hysteria2") {
    parts.push("hysteria2", host, String(port),
      "password=" + (node.password || ""));
    if (node.obfs) {
      parts.push("obfs=" + node.obfs);
      if (node["obfs-password"]) {
        parts.push("obfs-password=" + node["obfs-password"]);
      }
    }
    if (sni) parts.push("sni=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "anytls") {
    if (realityOf(node)) return null; // AnyTLS+Reality needs a kernel
    parts.push("anytls", host, String(port),
      "password=" + (node.password || ""));
    if (sni) parts.push("sni=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "snell") {
    parts.push("snell", host, String(port),
      "psk=" + (node.psk || node.password || ""));
    const o = node["obfs-opts"] || {};
    if (o.mode) {
      parts.push("obfs=" + o.mode);
      if (o.host) parts.push("obfs-host=" + o.host);
    }
    if (node.version) parts.push("version=" + node.version);
  } else if (t === "socks5") {
    parts.push(node.tls ? "socks5-tls" : "socks5", host, String(port));
    if (node.username) parts.push("username=" + node.username);
    if (node.password) parts.push("password=" + node.password);
    if (node.tls && sni) parts.push("sni=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "http") {
    parts.push("http", host, String(port));
    if (node.username) parts.push("username=" + node.username);
    if (node.password) parts.push("password=" + node.password);
    parts.push("tls=" + (node.tls ? "true" : "false"));
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "wireguard") {
    // Two-part form: the [Proxy] line only names a detached
    // [WireGuard <section>] block; renderPairs fills the unique
    // section name and attaches the block to the pair.
    return "wireguard, section-name=__WGSECTION__";
  } else {
    // vless, tuic, ssr, masque, ... — Surge has no native syntax
    // for them (see the header note); skip.
    return null;
  }
  if (node.tfo === true) parts.push("tfo=true");
  if (node.udp === true) parts.push("udp-relay=true");
  return parts.join(", ");
}

// ------------------------------------------------------------------- Loon
// Line style follows subconverter's proxyToLoon: "Name = type,host,
// port,..." with positional credentials in double quotes. VLESS is
// emitted in Loon 3.x's own syntax (transport / over-tls / flow /

function loonEmit(node) {
  const t = nodeType(node);
  const host = hostOf(node);
  const port = portOf(node);
  const sni = sniOf(node);
  const scv = node["skip-cert-verify"] === true;
  const net = netOf(node);
  const parts = [];
  const quoted = (v) => `"${String(v ?? "")}"`;
  if (t === "ss" || t === "shadowsocks") {
    parts.push("Shadowsocks", host, String(port),
      node.cipher || "aes-256-gcm", quoted(node.password || ""));
    const pl = String(node.plugin || "");
    const o = node["plugin-opts"] || {};
    if (pl === "obfs") {
      parts.push(String(o.mode || "http"));
      if (o.host) parts.push(String(o.host));
    } else if (pl) {
      return null;
    }
  } else if (t === "ssr") {
    parts.push("ShadowsocksR", host, String(port),
      node.cipher || "aes-256-cfb", quoted(node.password || ""),
      "protocol=" + (node.protocol || "origin"),
      "protocol-param=" + (node["protocol-param"] || ""),
      "obfs=" + (node.obfs || "plain"),
      "obfs-param=" + (node["obfs-param"] || ""));
  } else if (t === "vmess") {
    if (net !== "tcp" && net !== "ws") return null;
    const method = !node.cipher || node.cipher === "auto"
      ? "chacha20-ietf-poly1305" : node.cipher;
    parts.push("vmess", host, String(port), method,
      quoted(node.uuid || ""),
      "over-tls=" + (node.tls ? "true" : "false"));
    if (node.tls && sni) parts.push("tls-name=" + sni);
    if (net === "ws") {
      parts.push("transport=ws");
      if (wsPathOf(node)) parts.push("path=" + wsPathOf(node));
      if (wsHostOf(node)) parts.push("host=" + wsHostOf(node));
    } else {
      parts.push("transport=tcp");
    }
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "vless") {
    if (net !== "tcp" && net !== "ws") return null;
    parts.push("VLESS", host, String(port), quoted(node.uuid || ""));
    if (net === "ws") {
      parts.push("transport=ws");
      if (wsPathOf(node)) parts.push("path=" + wsPathOf(node));
      if (wsHostOf(node)) parts.push("host=" + wsHostOf(node));
    } else {
      parts.push("transport=tcp");
    }
    if (node.flow) parts.push("flow=" + node.flow);
    const ro = realityOf(node);
    if (ro) {
      parts.push("public-key=" + quoted(ro["public-key"] || ""));
      if (ro["short-id"]) parts.push("short-id=" + ro["short-id"]);
    }
    parts.push("over-tls=" + (node.tls || ro ? "true" : "false"));
    if (sni) parts.push("sni=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "trojan") {
    parts.push("trojan", host, String(port), quoted(node.password || ""));
    if (net === "ws") {
      parts.push("transport=ws");
      if (wsPathOf(node)) parts.push("path=" + wsPathOf(node));
      if (wsHostOf(node)) parts.push("host=" + wsHostOf(node));
    }
    if (sni) parts.push("tls-name=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "hysteria2") {
    parts.push("hysteria2", host, String(port), quoted(node.password || ""));
    if (node.obfs) {
      parts.push("obfs=" + node.obfs);
      if (node["obfs-password"]) {
        parts.push("obfs-password=" + node["obfs-password"]);
      }
    }
    if (sni) parts.push("sni=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "tuic") {
    parts.push("tuic", host, String(port), quoted(node.uuid || ""),
      quoted(node.password || ""));
    const alpn = Array.isArray(node.alpn) && node.alpn.length
      ? node.alpn[0] : "h3";
    parts.push("alpn=" + alpn);
    if (node["congestion-controller"]) {
      parts.push("congestion-controller=" + node["congestion-controller"]);
    }
    if (node["udp-relay-mode"]) {
      parts.push("udp-relay-mode=" + node["udp-relay-mode"]);
    }
    if (sni) parts.push("sni=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "anytls") {
    parts.push("anytls", host, String(port), quoted(node.password || ""));
    if (sni) parts.push("sni=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "snell") {
    parts.push("snell", host, String(port),
      "psk=" + (node.psk || node.password || ""));
    const o = node["obfs-opts"] || {};
    if (o.mode) {
      parts.push("obfs=" + o.mode);
      if (o.host) parts.push("obfs-host=" + o.host);
    }
    if (node.version) parts.push("version=" + node.version);
  } else if (t === "socks5") {
    parts.push("socks5", host, String(port));
    if (node.username || node.password) {
      parts.push(String(node.username || ""), quoted(node.password || ""));
    }
    parts.push("over-tls=" + (node.tls ? "true" : "false"));
    if (node.tls && sni) parts.push("tls-name=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "http") {
    parts.push(node.tls ? "https" : "http", host, String(port));
    if (node.username || node.password) {
      parts.push(String(node.username || ""), quoted(node.password || ""));
    }
    if (node.tls && sni) parts.push("tls-name=" + sni);
    if (scv) parts.push("skip-cert-verify=true");
  } else if (t === "wireguard") {
    // Loon single-line form; dns/dnsv6 split by family, values
    // with commas or "=" quoted. udp=true is appended below.
    parts.push("WireGuard");
    if (node.ip) parts.push("interface-ip=" + node.ip);
    if (node.ipv6) parts.push("interface-ipv6=" + node.ipv6);
    parts.push("private-key=" + quoted(node["private-key"] || ""));
    if (node.mtu) parts.push("mtu=" + node.mtu);
    const dns = node._dns || node.dns || [];
    const dns4 = dns.filter((d) => !String(d).includes(":"));
    const dns6 = dns.filter((d) => String(d).includes(":"));
    if (dns4.length) parts.push("dns=" + dns4.join(","));
    if (dns6.length) parts.push("dnsv6=" + dns6.join(","));
    const peers = wgPeersOf(node);
    const ka = peers[0] && peers[0]["persistent-keepalive"];
    if (ka) parts.push("keepalive=" + ka);
    const peerStrs = peers.map((pr) => {
      const bits = ["public-key=" + quoted(pr["public-key"])];
      if (pr["pre-shared-key"]) {
        bits.push("preshared-key=" + quoted(pr["pre-shared-key"]));
      }
      if (pr.reserved) {
        bits.push(`reserved=[${pr.reserved.join(",")}]`);
      }
      bits.push("allowed-ips=" + quoted(pr["allowed-ips"].join(",")));
      bits.push(`endpoint=${urlHost(String(pr.server))}:${pr.port}`);
      return "{" + bits.join(",") + "}";
    });
    parts.push(`peers=[${peerStrs.join(",")}]`);
  } else {
    return null;
  }
  if (node.tfo === true) parts.push("fast-open=true");
  if (node.udp === true) parts.push("udp=true");
  return parts.join(",");
}

// ------------------------------------------------------------------ QuanX
// Line style follows the official sample.conf: "type=host:port,
// key=value, ..., tag=Name" in [server_local]; groups are [policy]
// lines. Reality uses reality-base64-pubkey / reality-hex-shortid

function quanxEmit(node) {
  const t = nodeType(node);
  const host = hostOf(node);
  const port = portOf(node);
  const sni = sniOf(node);
  const scv = node["skip-cert-verify"] === true;
  const net = netOf(node);
  const ro = realityOf(node);
  const parts = [];
  const realityParams = () => {
    if (!ro) return;
    parts.push("reality-base64-pubkey=" + (ro["public-key"] || ""));
    if (ro["short-id"]) {
      parts.push("reality-hex-shortid=" + ro["short-id"]);
    }
  };
  // Shared vmess/vless transport mapping (sample.conf): ws -> obfs=
  // ws|wss, plain TLS -> obfs=over-tls; obfs-host carries the SNI /
  // WS host. gRPC has no QuanX form.
  const obfsParams = (withTls) => {
    if (net === "grpc") return false;
    if (net === "ws") {
      parts.push("obfs=" + (withTls ? "wss" : "ws"));
      const h = wsHostOf(node) || sni;
      if (h) parts.push("obfs-host=" + h);
      if (wsPathOf(node)) parts.push("obfs-uri=" + wsPathOf(node));
    } else if (withTls) {
      parts.push("obfs=over-tls");
      if (sni) parts.push("obfs-host=" + sni);
    }
    return true;
  };
  if (t === "ss" || t === "shadowsocks") {
    parts.push(`shadowsocks=${host}:${port}`,
      "method=" + (node.cipher || "aes-256-gcm"),
      "password=" + (node.password || ""));
    const pl = String(node.plugin || "");
    const o = node["plugin-opts"] || {};
    if (pl === "obfs") {
      parts.push("obfs=" + (o.mode || "http"));
      if (o.host) parts.push("obfs-host=" + o.host);
    } else if (pl === "v2ray-plugin") {
      parts.push("obfs=" + (o.tls ? "wss" : "ws"));
      if (o.host) parts.push("obfs-host=" + o.host);
      if (o.path) parts.push("obfs-uri=" + o.path);
    } else if (pl) {
      return null;
    }
  } else if (t === "ssr") {
    parts.push(`shadowsocks=${host}:${port}`,
      "method=" + (node.cipher || "aes-256-cfb"),
      "password=" + (node.password || ""),
      "ssr-protocol=" + (node.protocol || "origin"));
    if (node["protocol-param"]) {
      parts.push("ssr-protocol-param=" + node["protocol-param"]);
    }
    parts.push("obfs=" + (node.obfs || "plain"));
    if (node["obfs-param"]) parts.push("obfs-host=" + node["obfs-param"]);
  } else if (t === "vmess") {
    const method = !node.cipher || node.cipher === "auto"
      ? "chacha20-ietf-poly1305" : node.cipher;
    parts.push(`vmess=${host}:${port}`, "method=" + method,
      "password=" + (node.uuid || ""));
    if (intOr(node.alterId, 0) !== 0) parts.push("aead=false");
    if (!obfsParams(!!node.tls || !!ro)) return null;
    realityParams();
    if (scv) parts.push("tls-verification=false");
  } else if (t === "vless") {
    parts.push(`vless=${host}:${port}`, "method=none",
      "password=" + (node.uuid || ""));
    if (!obfsParams(!!node.tls || !!ro)) return null;
    realityParams();
    if (node.flow) parts.push("vless-flow=" + node.flow);
    if (scv) parts.push("tls-verification=false");
  } else if (t === "trojan") {
    parts.push(`trojan=${host}:${port}`,
      "password=" + (node.password || ""));
    if (net === "ws") {
      // sample.conf: trojan over WS uses obfs=wss and must not also
      // carry over-tls / tls-host.
      parts.push("obfs=wss");
      const h = wsHostOf(node) || sni;
      if (h) parts.push("obfs-host=" + h);
      if (wsPathOf(node)) parts.push("obfs-uri=" + wsPathOf(node));
      realityParams();
    } else if (net === "tcp") {
      parts.push("over-tls=true");
      if (sni) parts.push("tls-host=" + sni);
      realityParams();
      if (scv) parts.push("tls-verification=false");
    } else {
      return null;
    }
  } else if (t === "anytls") {
    parts.push(`anytls=${host}:${port}`,
      "password=" + (node.password || ""), "over-tls=true");
    if (sni) parts.push("tls-host=" + sni);
    realityParams();
    if (scv) parts.push("tls-verification=false");
  } else if (t === "socks5") {
    parts.push(`socks5=${host}:${port}`);
    if (node.username) parts.push("username=" + node.username);
    if (node.password) parts.push("password=" + node.password);
    if (node.tls) {
      parts.push("over-tls=true");
      if (sni) parts.push("tls-host=" + sni);
      realityParams();
      if (scv) parts.push("tls-verification=false");
    }
  } else if (t === "http") {
    parts.push(`http=${host}:${port}`);
    if (node.username) parts.push("username=" + node.username);
    if (node.password) parts.push("password=" + node.password);
    if (node.tls) {
      parts.push("over-tls=true");
      if (sni) parts.push("tls-host=" + sni);
      realityParams();
      if (scv) parts.push("tls-verification=false");
    }
  } else {
    // hysteria2, tuic, snell, wireguard, ... — Quantumult X cannot
    // express them; skip.
    return null;
  }
  if (node.tfo === true) parts.push("fast-open=true");
  if (node.udp === true) parts.push("udp-relay=true");
  return parts.join(", ");
}


const TEXT_EMITTERS = { surge: surgeEmit, loon: loonEmit, quanx: quanxEmit };

let wgSectionSeq = 0;
function renderPairs(target, nodes) {
  const emit = TEXT_EMITTERS[target];
  const out = [];
  for (const n of nodes) {
    const body = emit(n);
    if (body === null) continue;
    const pair = { name: txtName(n.name), body };
    if (target === "surge" && body.includes("__WGSECTION__")) {
      const sec = `wg${++wgSectionSeq}`;
      pair.body = body.replace("__WGSECTION__", sec);
      pair.section = surgeWgSection(n, sec);
    }
    out.push(pair);
  }
  return out;
}


const PRIVATE_RULES = [
  ["10.0.0.0/8"], ["100.64.0.0/10"], ["127.0.0.0/8"],
  ["172.16.0.0/12"], ["192.168.0.0/16"],
];

// Region pairs are entry-side in a chain build (members are entry
// nodes; picking one rides the entry alone, picking 链式落地 at
// the end of the region select chains) and cover every node in a
// plain build. Proxy offers 链式落地 (chain only), 自动测速, the
// region groups and the entry / all nodes, with no DIRECT member;
// the 自动测速 pool is the entry pool in a chain build, every node
// in a plain build.
function assembleSurge(entries, exits) {
  const lines = [
    "# Generated by subscription-chain-converter (native Surge renderer)",
    "[General]", "loglevel = notify", "", "[Proxy]", "DIRECT = direct",
  ];
  for (const p of entries || []) lines.push(`${p.name} = ${p.body}`);
  for (const p of exits) {
    lines.push(`${p.name} = ${p.body}` +
      (entries ? `, underlying-proxy=${ENTRY_AUTO}` : ""));
  }
  const en = (entries || []).map((p) => p.name);
  const xn = exits.map((p) => p.name);
  const plan = regionPlan(entries ? en : xn);
  lines.push("", "[Proxy Group]");
  // Proxy ranks first in the group section (2026-12-14).
  lines.push("Proxy = select, " + [
    ...(entries ? [EXIT_AUTO] : []), AUTO_GROUP,
    ...plan.selectNames, ...(entries ? en : xn),
  ].join(", "));
  if (entries) {
    lines.push(`${EXIT_AUTO_SUB} = url-test, ${xn.join(", ")}, ` +
      `url=${TEST_URL}, interval=180, tolerance=200`);
    lines.push(`${EXIT_AUTO} = select, ${EXIT_AUTO_SUB}, ${xn.join(", ")}`);
    lines.push(`${ENTRY_AUTO_SUB} = url-test, ${en.join(", ")}, ` +
      `url=${TEST_URL}, interval=180, tolerance=200`);
    lines.push(`${ENTRY_AUTO} = select, ${ENTRY_AUTO_SUB}, ${en.join(", ")}`);
  }
  const pool = entries ? en : xn;
  lines.push(`${AUTO_GROUP} = url-test, ${pool.join(", ")}, ` +
    `url=${TEST_URL}, interval=180, tolerance=200`);
  // Region groups rank last in the group section (2026-12-14).
  for (const q of plan.pairs) {
    const auto = q.name + "-自动选择";
    lines.push(`${auto} = url-test, ${q.members.join(", ")}, ` +
      `url=${TEST_URL}, interval=180, tolerance=200`);
    lines.push(`${q.name} = select, ` +
      [auto, ...q.members, ...(entries ? [EXIT_AUTO] : [])].join(", "));
  }
  lines.push("", "[Rule]");
  for (const [cidr] of PRIVATE_RULES) {
    lines.push(`IP-CIDR,${cidr},DIRECT,no-resolve`);
  }
  lines.push("IP-CIDR6,::1/128,DIRECT,no-resolve",
    "GEOIP,CN,DIRECT", "FINAL,Proxy");
  for (const p of [...(entries || []), ...exits]) {
    if (p.section) lines.push("", p.section);
  }
  return lines.join("\n") + "\n";
}

function assembleLoon(entries, exits) {
  const lines = [
    "# Generated by subscription-chain-converter (native Loon renderer)",
    "[Proxy]",
  ];
  for (const p of entries || []) lines.push(`${p.name} = ${p.body}`);
  for (const p of exits) lines.push(`${p.name} = ${p.body}`);
  const en = (entries || []).map((p) => p.name);
  const xn = exits.map((p) => p.name);
  const plan = regionPlan(entries ? en : xn);
  if (entries) {
    // Loon's native chaining is a Chain policy (Loon 3.1+): the
    // hops are traversed in listed order, entry group first, exit
    // group second — the same shape as the clash dialer-proxy
    // layout, expressed with Loon's own mechanism.
    lines.push("", "[Proxy Chain]",
      `${CHAIN_GROUP} = ${ENTRY_AUTO},${EXIT_AUTO},udp=true`);
  }
  lines.push("", "[Proxy Group]");
  // Proxy ranks first in the group section (2026-12-14).
  lines.push("Proxy = select," + [
    ...(entries ? [CHAIN_GROUP, EXIT_AUTO] : []), AUTO_GROUP,
    ...plan.selectNames, ...(entries ? en : xn),
  ].join(","));
  if (entries) {
    lines.push(`${EXIT_AUTO_SUB} = url-test,${xn.join(",")},` +
      `url=${TEST_URL},interval=180,tolerance=200`);
    lines.push(`${EXIT_AUTO} = select,${EXIT_AUTO_SUB},${xn.join(",")}`);
    lines.push(`${ENTRY_AUTO_SUB} = url-test,${en.join(",")},` +
      `url=${TEST_URL},interval=180,tolerance=200`);
    lines.push(`${ENTRY_AUTO} = select,${ENTRY_AUTO_SUB},${en.join(",")}`);
  }
  const pool = entries ? en : xn;
  lines.push(`${AUTO_GROUP} = url-test,${pool.join(",")},` +
    `url=${TEST_URL},interval=180,tolerance=200`);
  // Region groups rank last in the group section (2026-12-14).
  for (const q of plan.pairs) {
    const auto = q.name + "-自动选择";
    lines.push(`${auto} = url-test,${q.members.join(",")},` +
      `url=${TEST_URL},interval=180,tolerance=200`);
    lines.push(`${q.name} = select,` +
      [auto, ...q.members, ...(entries ? [EXIT_AUTO] : [])].join(","));
  }
  lines.push("", "[Rule]");
  for (const [cidr] of PRIVATE_RULES) {
    lines.push(`IP-CIDR,${cidr},DIRECT,no-resolve`);
  }
  lines.push("IP-CIDR6,::1/128,DIRECT,no-resolve",
    "GEOIP,CN,DIRECT", "FINAL,Proxy");
  return lines.join("\n") + "\n";
}

function assembleQuanx(entries, exits) {
  const lines = [
    "# Generated by subscription-chain-converter (native Quantumult X renderer)",
    "[general]", `server_check_url = ${TEST_URL}`, "", "[server_local]",
  ];
  for (const p of entries || []) lines.push(`${p.body}, tag=${p.name}`);
  for (const p of exits) {
    lines.push(`${p.body}` +
      (entries ? `, via-server=${ENTRY_AUTO}` : "") +
      `, tag=${p.name}`);
  }
  const en = (entries || []).map((p) => p.name);
  const xn = exits.map((p) => p.name);
  const plan = regionPlan(entries ? en : xn);
  lines.push("", "[policy]");
  // Proxy ranks first in the policy section (2026-12-14).
  lines.push("static=Proxy, " + [
    ...(entries ? [EXIT_AUTO] : []), AUTO_GROUP,
    ...plan.selectNames, ...(entries ? en : xn),
  ].join(", "));
  if (entries) {
    lines.push(`url-latency-benchmark=${EXIT_AUTO_SUB}, ${xn.join(", ")}, ` +
      "check-interval=180, tolerance=200");
    lines.push(`static=${EXIT_AUTO}, ${EXIT_AUTO_SUB}, ${xn.join(", ")}`);
    lines.push(`url-latency-benchmark=${ENTRY_AUTO_SUB}, ${en.join(", ")}, ` +
      "check-interval=180, tolerance=200");
    lines.push(`static=${ENTRY_AUTO}, ${ENTRY_AUTO_SUB}, ${en.join(", ")}`);
  }
  const pool = entries ? en : xn;
  lines.push(`url-latency-benchmark=${AUTO_GROUP}, ${pool.join(", ")}, ` +
    "check-interval=180, tolerance=200");
  // Region groups rank last in the policy section (2026-12-14).
  for (const q of plan.pairs) {
    const auto = q.name + "-自动选择";
    lines.push(`url-latency-benchmark=${auto}, ${q.members.join(", ")}, ` +
      "check-interval=180, tolerance=200");
    lines.push(`static=${q.name}, ` +
      [auto, ...q.members, ...(entries ? [EXIT_AUTO] : [])].join(", "));
  }
  lines.push("", "[filter_local]");
  for (const [cidr] of PRIVATE_RULES) {
    lines.push(`ip-cidr, ${cidr}, direct`);
  }
  lines.push("ip6-cidr, ::1/128, direct", "geoip, cn, direct",
    "final, Proxy");
  return lines.join("\n") + "\n";
}

const TEXT_ASSEMBLERS = {
  surge: assembleSurge, loon: assembleLoon, quanx: assembleQuanx,
};

const TEXT_FORMAT_NAMES = {
  surge: "Surge", loon: "Loon", quanx: "Quantumult X",
};

function buildTextPlain(target, nodes) {
  if (target === "v2ray") {
    const links = [];
    for (const n of nodes) {
      const link = nodeToShareLink(n);
      if (link) links.push(link);
    }
    if (!links.length) {
      throw new Error("没有可输出为分享链接的节点");
    }
    return [textToB64(links.join("\n") + "\n"),
      "text/plain; charset=utf-8"];
  }
  const pairs = renderPairs(target, nodes);
  dedupeTextPairs(null, pairs);
  if (!pairs.length) {
    throw new Error(`没有 ${TEXT_FORMAT_NAMES[target]} 可用的节点` +
      "（该客户端不支持所给协议）");
  }
  let body = TEXT_ASSEMBLERS[target](null, pairs);
  {
    const skippedTypes = target === "quanx"
      ? ["wireguard", "masque"] : ["masque"];
    const skipped = nodes.filter((n) =>
      skippedTypes.includes(nodeType(n))).length;
    if (skipped) {
      body = `# ${skipped} 个 ${target === "quanx" ? "WireGuard/MASQUE" : "MASQUE"} 节点 ` +
        `${TEXT_FORMAT_NAMES[target]} 不支持，已跳过\n` + body;
    }
  }
  return [body, "text/plain; charset=utf-8"];
}

function chainPool(nodes) {
  return nodes.filter((n) => {
    const t = String(n.type ?? "").toLowerCase();
    return t !== "direct" && t !== "reject";
  });
}


function nodeType(node) {
  const t = String(node.type || "").toLowerCase();
  return t === "hy2" ? "hysteria2" : t;
}


function b64UrlText(s) {
  return textToB64(s).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
}


function hostOf(node) {
  return String(node.server ?? "");
}

function urlHost(host) {
  return host.includes(":") && !host.startsWith("[")
    ? `[${host}]` : host;
}


function portOf(node) {
  return toPort(node.port, 443);
}

// ------------------------------------------------------------------ Surge
// Line style follows subconverter's proxyToSurge (", " separators,
// key=value params). Per Surge's own manual the Hysteria2 type
// keyword is "hysteria2" (subconverter's "hysteria" predates it).

function nonEmptyObj(v) {
  return isObj(v) && Object.keys(v).length > 0;
}

function toPort(v, dflt) {
  if (v === null || v === undefined || v === "" || v === 0) return dflt;
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : dflt;
}

function ssPluginSip002(node) {
  const pl = String(node.plugin || "");
  const o = node["plugin-opts"] || {};
  if (pl === "obfs") {
    const parts = ["obfs-local", "obfs=" + (o.mode || "http")];
    if (o.host) parts.push("obfs-host=" + o.host);
    return parts.join(";");
  }
  if (pl === "v2ray-plugin") {
    const parts = ["v2ray-plugin", "mode=" + (o.mode || "websocket")];
    if (o.tls) parts.push("tls");
    if (o.host) parts.push("host=" + o.host);
    if (o.path) parts.push("path=" + o.path);
    return parts.join(";");
  }
  return "";
}

const _enc = new TextEncoder();
const _dec = new TextDecoder();

function isObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}


// ------------------------------------------------------------ driver
// Post-gather half of the CF edition's mergeTextChain: the caller
// (landing_server.py) performs the gather and passes the raw pools;
// filtering and rendering happen here exactly as there.
function textChainFromPools(target, entryPool, exitPool) {
  if (target === "v2ray") {
    const xnodes = chainPool(exitPool || []);
    if (!xnodes.length) throw new Error("没有可用节点");
    return buildTextPlain("v2ray", xnodes);
  }
  const enodes = chainPool(entryPool || []);
  if (!enodes.length) throw new Error("没有可用节点");
  const xnodes = chainPool(exitPool || []);
  if (!xnodes.length) throw new Error("没有可用节点");
  const entries = renderPairs(target, enodes);
  const exits = renderPairs(target, xnodes);
  dedupeTextPairs(entries, exits);
  if (!entries.length || !exits.length) {
    throw new Error(`没有 ${TEXT_FORMAT_NAMES[target]} 可用的` +
      "入口或出口节点（该客户端不支持所给协议）");
  }
  let body = TEXT_ASSEMBLERS[target](entries, exits);
  {
    const skippedTypes = target === "quanx"
      ? ["wireguard", "masque"] : ["masque"];
    const skipped = [...enodes, ...xnodes].filter((n) =>
      skippedTypes.includes(nodeType(n))).length;
    if (skipped) {
      body = `# ${skipped} 个 ${target === "quanx" ? "WireGuard/MASQUE" : "MASQUE"} 节点 ` +
        `${TEXT_FORMAT_NAMES[target]} 不支持，已跳过\n` + body;
    }
  }
  return [body, "text/plain; charset=utf-8"];
}

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => { input += d; });
process.stdin.on("end", () => {
  try {
    const req = JSON.parse(input);
    const [body] = Array.isArray(req.plain)
      ? buildTextPlain(req.target, req.plain)
      : textChainFromPools(req.target, req.entries, req.exits);
    process.stdout.write(body);
  } catch (e) {
    process.stderr.write(String((e && e.message) || e));
    process.exit(1);
  }
});
