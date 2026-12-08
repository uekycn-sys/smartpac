package cfip

import "strings"

// ColoInfo describes a Cloudflare edge data center (IATA PoP code).
type ColoInfo struct {
	Code        string
	CountryCode string
	Country     string
	City        string
}

var coloMap = map[string]ColoInfo{
	// Germany
	"FRA": {Code: "FRA", CountryCode: "DE", Country: "德国", City: "法兰克福"},
	"DUS": {Code: "DUS", CountryCode: "DE", Country: "德国", City: "杜塞尔多夫"},
	"HAM": {Code: "HAM", CountryCode: "DE", Country: "德国", City: "汉堡"},
	"MUC": {Code: "MUC", CountryCode: "DE", Country: "德国", City: "慕尼黑"},
	"TXL": {Code: "TXL", CountryCode: "DE", Country: "德国", City: "柏林"},
	"BER": {Code: "BER", CountryCode: "DE", Country: "德国", City: "柏林"},
	"STR": {Code: "STR", CountryCode: "DE", Country: "德国", City: "斯图加特"},

	// Europe
	"AMS": {Code: "AMS", CountryCode: "NL", Country: "荷兰", City: "阿姆斯特丹"},
	"LHR": {Code: "LHR", CountryCode: "GB", Country: "英国", City: "伦敦"},
	"MAN": {Code: "MAN", CountryCode: "GB", Country: "英国", City: "曼彻斯特"},
	"EDI": {Code: "EDI", CountryCode: "GB", Country: "英国", City: "爱丁堡"},
	"CDG": {Code: "CDG", CountryCode: "FR", Country: "法国", City: "巴黎"},
	"MRS": {Code: "MRS", CountryCode: "FR", Country: "法国", City: "马赛"},
	"LYS": {Code: "LYS", CountryCode: "FR", Country: "法国", City: "里昂"},
	"ZRH": {Code: "ZRH", CountryCode: "CH", Country: "瑞士", City: "苏黎世"},
	"GVA": {Code: "GVA", CountryCode: "CH", Country: "瑞士", City: "日内瓦"},
	"VIE": {Code: "VIE", CountryCode: "AT", Country: "奥地利", City: "维也纳"},
	"BRU": {Code: "BRU", CountryCode: "BE", Country: "比利时", City: "布鲁塞尔"},
	"CPH": {Code: "CPH", CountryCode: "DK", Country: "丹麦", City: "哥本哈根"},
	"ARN": {Code: "ARN", CountryCode: "SE", Country: "瑞典", City: "斯德哥尔摩"},
	"GOT": {Code: "GOT", CountryCode: "SE", Country: "瑞典", City: "哥德堡"},
	"OSL": {Code: "OSL", CountryCode: "NO", Country: "挪威", City: "奥斯陆"},
	"HEL": {Code: "HEL", CountryCode: "FI", Country: "芬兰", City: "赫尔辛基"},
	"WAW": {Code: "WAW", CountryCode: "PL", Country: "波兰", City: "华沙"},
	"PRG": {Code: "PRG", CountryCode: "CZ", Country: "捷克", City: "布拉格"},
	"MAD": {Code: "MAD", CountryCode: "ES", Country: "西班牙", City: "马德里"},
	"BCN": {Code: "BCN", CountryCode: "ES", Country: "西班牙", City: "巴塞罗那"},
	"MXP": {Code: "MXP", CountryCode: "IT", Country: "意大利", City: "米兰"},
	"FCO": {Code: "FCO", CountryCode: "IT", Country: "意大利", City: "罗马"},
	"PMO": {Code: "PMO", CountryCode: "IT", Country: "意大利", City: "巴勒莫"},
	"DUB": {Code: "DUB", CountryCode: "IE", Country: "爱尔兰", City: "都柏林"},
	"LIS": {Code: "LIS", CountryCode: "PT", Country: "葡萄牙", City: "里斯本"},
	"LUX": {Code: "LUX", CountryCode: "LU", Country: "卢森堡", City: "卢森堡"},
	"BUD": {Code: "BUD", CountryCode: "HU", Country: "匈牙利", City: "布达佩斯"},
	"OTP": {Code: "OTP", CountryCode: "RO", Country: "罗马尼亚", City: "布加勒斯特"},
	"SOF": {Code: "SOF", CountryCode: "BG", Country: "保加利亚", City: "索非亚"},
	"ATH": {Code: "ATH", CountryCode: "GR", Country: "希腊", City: "雅典"},
	"SKG": {Code: "SKG", CountryCode: "GR", Country: "希腊", City: "塞萨洛尼基"},
	"RIX": {Code: "RIX", CountryCode: "LV", Country: "拉脱维亚", City: "里加"},
	"TLL": {Code: "TLL", CountryCode: "EE", Country: "爱沙尼亚", City: "塔林"},
	"VNO": {Code: "VNO", CountryCode: "LT", Country: "立陶宛", City: "维尔纽斯"},
	"KEF": {Code: "KEF", CountryCode: "IS", Country: "冰岛", City: "雷克雅未克"},
	"ZAG": {Code: "ZAG", CountryCode: "HR", Country: "克罗地亚", City: "萨格勒布"},
	"BTS": {Code: "BTS", CountryCode: "SK", Country: "斯洛伐克", City: "布拉迪斯拉发"},
	"BEG": {Code: "BEG", CountryCode: "RS", Country: "塞尔维亚", City: "贝尔格莱德"},
	"LCA": {Code: "LCA", CountryCode: "CY", Country: "塞浦路斯", City: "拉纳卡"},

	// North America
	"SJC": {Code: "SJC", CountryCode: "US", Country: "美国", City: "圣何塞"},
	"LAX": {Code: "LAX", CountryCode: "US", Country: "美国", City: "洛杉矶"},
	"SEA": {Code: "SEA", CountryCode: "US", Country: "美国", City: "西雅图"},
	"PDX": {Code: "PDX", CountryCode: "US", Country: "美国", City: "波特兰"},
	"SFO": {Code: "SFO", CountryCode: "US", Country: "美国", City: "旧金山"},
	"SMF": {Code: "SMF", CountryCode: "US", Country: "美国", City: "萨克拉门托"},
	"SAN": {Code: "SAN", CountryCode: "US", Country: "美国", City: "圣地亚哥"},
	"PHX": {Code: "PHX", CountryCode: "US", Country: "美国", City: "菲尼克斯"},
	"LAS": {Code: "LAS", CountryCode: "US", Country: "美国", City: "拉斯维加斯"},
	"DEN": {Code: "DEN", CountryCode: "US", Country: "美国", City: "丹佛"},
	"SLC": {Code: "SLC", CountryCode: "US", Country: "美国", City: "盐湖城"},
	"DFW": {Code: "DFW", CountryCode: "US", Country: "美国", City: "达拉斯"},
	"IAH": {Code: "IAH", CountryCode: "US", Country: "美国", City: "休斯顿"},
	"AUS": {Code: "AUS", CountryCode: "US", Country: "美国", City: "奥斯汀"},
	"ORD": {Code: "ORD", CountryCode: "US", Country: "美国", City: "芝加哥"},
	"MSP": {Code: "MSP", CountryCode: "US", Country: "美国", City: "明尼阿波利斯"},
	"DTW": {Code: "DTW", CountryCode: "US", Country: "美国", City: "底特律"},
	"IAD": {Code: "IAD", CountryCode: "US", Country: "美国", City: "阿什本"},
	"EWR": {Code: "EWR", CountryCode: "US", Country: "美国", City: "纽瓦克"},
	"JFK": {Code: "JFK", CountryCode: "US", Country: "美国", City: "纽约"},
	"BOS": {Code: "BOS", CountryCode: "US", Country: "美国", City: "波士顿"},
	"PHL": {Code: "PHL", CountryCode: "US", Country: "美国", City: "费城"},
	"ATL": {Code: "ATL", CountryCode: "US", Country: "美国", City: "亚特兰大"},
	"MIA": {Code: "MIA", CountryCode: "US", Country: "美国", City: "迈阿密"},
	"TPA": {Code: "TPA", CountryCode: "US", Country: "美国", City: "坦帕"},
	"JAX": {Code: "JAX", CountryCode: "US", Country: "美国", City: "杰克逊维尔"},
	"CLT": {Code: "CLT", CountryCode: "US", Country: "美国", City: "夏洛特"},
	"BNA": {Code: "BNA", CountryCode: "US", Country: "美国", City: "纳什维尔"},
	"MCI": {Code: "MCI", CountryCode: "US", Country: "美国", City: "堪萨斯城"},
	"STL": {Code: "STL", CountryCode: "US", Country: "美国", City: "圣路易斯"},
	"HNL": {Code: "HNL", CountryCode: "US", Country: "美国", City: "檀香山"},
	"YVR": {Code: "YVR", CountryCode: "CA", Country: "加拿大", City: "温哥华"},
	"YYZ": {Code: "YYZ", CountryCode: "CA", Country: "加拿大", City: "多伦多"},
	"YUL": {Code: "YUL", CountryCode: "CA", Country: "加拿大", City: "蒙特利尔"},
	"YYC": {Code: "YYC", CountryCode: "CA", Country: "加拿大", City: "卡尔加里"},
	"YWG": {Code: "YWG", CountryCode: "CA", Country: "加拿大", City: "温尼伯"},

	// Asia-Pacific
	"NRT": {Code: "NRT", CountryCode: "JP", Country: "日本", City: "东京"},
	"HND": {Code: "HND", CountryCode: "JP", Country: "日本", City: "东京"},
	"KIX": {Code: "KIX", CountryCode: "JP", Country: "日本", City: "大阪"},
	"FUK": {Code: "FUK", CountryCode: "JP", Country: "日本", City: "福冈"},
	"OKA": {Code: "OKA", CountryCode: "JP", Country: "日本", City: "冲绳"},
	"ICN": {Code: "ICN", CountryCode: "KR", Country: "韩国", City: "首尔"},
	"SIN": {Code: "SIN", CountryCode: "SG", Country: "新加坡", City: "新加坡"},
	"TPE": {Code: "TPE", CountryCode: "TW", Country: "中国台湾", City: "台北"},
	"KHH": {Code: "KHH", CountryCode: "TW", Country: "中国台湾", City: "高雄"},
	"HKG": {Code: "HKG", CountryCode: "HK", Country: "中国香港", City: "中国香港"},
	"MFM": {Code: "MFM", CountryCode: "MO", Country: "中国澳门", City: "中国澳门"},
	"KUL": {Code: "KUL", CountryCode: "MY", Country: "马来西亚", City: "吉隆坡"},
	"JHB": {Code: "JHB", CountryCode: "MY", Country: "马来西亚", City: "新山"},
	"BKK": {Code: "BKK", CountryCode: "TH", Country: "泰国", City: "曼谷"},
	"CNX": {Code: "CNX", CountryCode: "TH", Country: "泰国", City: "清迈"},
	"SGN": {Code: "SGN", CountryCode: "VN", Country: "越南", City: "胡志明市"},
	"HAN": {Code: "HAN", CountryCode: "VN", Country: "越南", City: "河内"},
	"DAD": {Code: "DAD", CountryCode: "VN", Country: "越南", City: "岘港"},
	"MNL": {Code: "MNL", CountryCode: "PH", Country: "菲律宾", City: "马尼拉"},
	"CEB": {Code: "CEB", CountryCode: "PH", Country: "菲律宾", City: "宿务"},
	"CGK": {Code: "CGK", CountryCode: "ID", Country: "印度尼西亚", City: "雅加达"},
	"DPS": {Code: "DPS", CountryCode: "ID", Country: "印度尼西亚", City: "巴厘岛"},
	"SYD": {Code: "SYD", CountryCode: "AU", Country: "澳大利亚", City: "悉尼"},
	"MEL": {Code: "MEL", CountryCode: "AU", Country: "澳大利亚", City: "墨尔本"},
	"BNE": {Code: "BNE", CountryCode: "AU", Country: "澳大利亚", City: "布里斯班"},
	"PER": {Code: "PER", CountryCode: "AU", Country: "澳大利亚", City: "珀斯"},
	"ADL": {Code: "ADL", CountryCode: "AU", Country: "澳大利亚", City: "阿德莱德"},
	"AKL": {Code: "AKL", CountryCode: "NZ", Country: "新西兰", City: "奥克兰"},
	"CHC": {Code: "CHC", CountryCode: "NZ", Country: "新西兰", City: "基督城"},
	"DEL": {Code: "DEL", CountryCode: "IN", Country: "印度", City: "新德里"},
	"BOM": {Code: "BOM", CountryCode: "IN", Country: "印度", City: "孟买"},
	"MAA": {Code: "MAA", CountryCode: "IN", Country: "印度", City: "金奈"},
	"BLR": {Code: "BLR", CountryCode: "IN", Country: "印度", City: "班加罗尔"},
	"HYD": {Code: "HYD", CountryCode: "IN", Country: "印度", City: "海得拉巴"},
	"CCU": {Code: "CCU", CountryCode: "IN", Country: "印度", City: "加尔各答"},
	"AMD": {Code: "AMD", CountryCode: "IN", Country: "印度", City: "艾哈迈达巴德"},
	"CMB": {Code: "CMB", CountryCode: "LK", Country: "斯里兰卡", City: "科伦坡"},
	"KTM": {Code: "KTM", CountryCode: "NP", Country: "尼泊尔", City: "加德满都"},
	"DAC": {Code: "DAC", CountryCode: "BD", Country: "孟加拉国", City: "达卡"},
	"KHI": {Code: "KHI", CountryCode: "PK", Country: "巴基斯坦", City: "卡拉奇"},
	"LHE": {Code: "LHE", CountryCode: "PK", Country: "巴基斯坦", City: "拉合尔"},
	"ISB": {Code: "ISB", CountryCode: "PK", Country: "巴基斯坦", City: "伊斯兰堡"},
	"PNH": {Code: "PNH", CountryCode: "KH", Country: "柬埔寨", City: "金边"},
	"VTE": {Code: "VTE", CountryCode: "LA", Country: "老挝", City: "万象"},
	"RGN": {Code: "RGN", CountryCode: "MM", Country: "缅甸", City: "仰光"},
	"ULN": {Code: "ULN", CountryCode: "MN", Country: "蒙古", City: "乌兰巴托"},
	"GUM": {Code: "GUM", CountryCode: "GU", Country: "关岛", City: "关岛"},

	// Mainland China
	"CAN": {Code: "CAN", CountryCode: "CN", Country: "中国大陆", City: "广州"},
	"SHA": {Code: "SHA", CountryCode: "CN", Country: "中国大陆", City: "上海"},
	"PVG": {Code: "PVG", CountryCode: "CN", Country: "中国大陆", City: "上海"},
	"PEK": {Code: "PEK", CountryCode: "CN", Country: "中国大陆", City: "北京"},
	"PKX": {Code: "PKX", CountryCode: "CN", Country: "中国大陆", City: "北京"},
	"SZX": {Code: "SZX", CountryCode: "CN", Country: "中国大陆", City: "深圳"},
	"CTU": {Code: "CTU", CountryCode: "CN", Country: "中国大陆", City: "成都"},
	"HGH": {Code: "HGH", CountryCode: "CN", Country: "中国大陆", City: "杭州"},
	"NKG": {Code: "NKG", CountryCode: "CN", Country: "中国大陆", City: "南京"},
	"TSN": {Code: "TSN", CountryCode: "CN", Country: "中国大陆", City: "天津"},
	"WUH": {Code: "WUH", CountryCode: "CN", Country: "中国大陆", City: "武汉"},
	"XIY": {Code: "XIY", CountryCode: "CN", Country: "中国大陆", City: "西安"},
	"CGO": {Code: "CGO", CountryCode: "CN", Country: "中国大陆", City: "郑州"},
	"CSX": {Code: "CSX", CountryCode: "CN", Country: "中国大陆", City: "长沙"},
	"DLC": {Code: "DLC", CountryCode: "CN", Country: "中国大陆", City: "大连"},
	"FOC": {Code: "FOC", CountryCode: "CN", Country: "中国大陆", City: "福州"},
	"HRB": {Code: "HRB", CountryCode: "CN", Country: "中国大陆", City: "哈尔滨"},
	"JNA": {Code: "JNA", CountryCode: "CN", Country: "中国大陆", City: "济南"},
	"TNA": {Code: "TNA", CountryCode: "CN", Country: "中国大陆", City: "济南"},
	"KMG": {Code: "KMG", CountryCode: "CN", Country: "中国大陆", City: "昆明"},
	"KHN": {Code: "KHN", CountryCode: "CN", Country: "中国大陆", City: "南昌"},
	"NNG": {Code: "NNG", CountryCode: "CN", Country: "中国大陆", City: "南宁"},
	"TAO": {Code: "TAO", CountryCode: "CN", Country: "中国大陆", City: "青岛"},
	"SHE": {Code: "SHE", CountryCode: "CN", Country: "中国大陆", City: "沈阳"},
	"SJW": {Code: "SJW", CountryCode: "CN", Country: "中国大陆", City: "石家庄"},
	"TYN": {Code: "TYN", CountryCode: "CN", Country: "中国大陆", City: "太原"},
	"URC": {Code: "URC", CountryCode: "CN", Country: "中国大陆", City: "乌鲁木齐"},
	"XMN": {Code: "XMN", CountryCode: "CN", Country: "中国大陆", City: "厦门"},
	"CKG": {Code: "CKG", CountryCode: "CN", Country: "中国大陆", City: "重庆"},

	// Russia & Restricted Regions
	"DME": {Code: "DME", CountryCode: "RU", Country: "俄罗斯", City: "莫斯科"},
	"SVO": {Code: "SVO", CountryCode: "RU", Country: "俄罗斯", City: "莫斯科"},
	"LED": {Code: "LED", CountryCode: "RU", Country: "俄罗斯", City: "圣彼得堡"},
	"KJA": {Code: "KJA", CountryCode: "RU", Country: "俄罗斯", City: "克拉斯诺亚尔斯克"},
	"SVX": {Code: "SVX", CountryCode: "RU", Country: "俄罗斯", City: "叶卡捷琳堡"},
	"MSQ": {Code: "MSQ", CountryCode: "BY", Country: "白俄罗斯", City: "明斯克"},
	"THR": {Code: "THR", CountryCode: "IR", Country: "伊朗", City: "德黑兰"},
	"HAV": {Code: "HAV", CountryCode: "CU", Country: "古巴", City: "哈瓦那"},

	// Middle East, Latin America & Africa
	"DXB": {Code: "DXB", CountryCode: "AE", Country: "阿联酋", City: "迪拜"},
	"AUH": {Code: "AUH", CountryCode: "AE", Country: "阿联酋", City: "阿布扎比"},
	"DOH": {Code: "DOH", CountryCode: "QA", Country: "卡塔尔", City: "多哈"},
	"BAH": {Code: "BAH", CountryCode: "BH", Country: "巴林", City: "麦纳麦"},
	"RUH": {Code: "RUH", CountryCode: "SA", Country: "沙特阿拉伯", City: "利雅得"},
	"JED": {Code: "JED", CountryCode: "SA", Country: "沙特阿拉伯", City: "吉达"},
	"DMM": {Code: "DMM", CountryCode: "SA", Country: "沙特阿拉伯", City: "达曼"},
	"MCT": {Code: "MCT", CountryCode: "OM", Country: "阿曼", City: "马斯喀特"},
	"KWI": {Code: "KWI", CountryCode: "KW", Country: "科威特", City: "科威特城"},
	"AMM": {Code: "AMM", CountryCode: "JO", Country: "约旦", City: "安曼"},
	"TLV": {Code: "TLV", CountryCode: "IL", Country: "以色列", City: "特拉维夫"},
	"IST": {Code: "IST", CountryCode: "TR", Country: "土耳其", City: "伊斯坦布尔"},
	"ADB": {Code: "ADB", CountryCode: "TR", Country: "土耳其", City: "伊兹密尔"},
	"GRU": {Code: "GRU", CountryCode: "BR", Country: "巴西", City: "圣保罗"},
	"GIG": {Code: "GIG", CountryCode: "BR", Country: "巴西", City: "里约热内卢"},
	"FOR": {Code: "FOR", CountryCode: "BR", Country: "巴西", City: "福塔莱萨"},
	"EZE": {Code: "EZE", CountryCode: "AR", Country: "阿根廷", City: "布宜诺斯艾利斯"},
	"SCL": {Code: "SCL", CountryCode: "CL", Country: "智利", City: "圣地亚哥"},
	"BOG": {Code: "BOG", CountryCode: "CO", Country: "哥伦比亚", City: "波哥大"},
	"LIM": {Code: "LIM", CountryCode: "PE", Country: "秘鲁", City: "利马"},
	"MEX": {Code: "MEX", CountryCode: "MX", Country: "墨西哥", City: "墨西哥城"},
	"QRO": {Code: "QRO", CountryCode: "MX", Country: "墨西哥", City: "克雷塔罗"},
	"PTY": {Code: "PTY", CountryCode: "PA", Country: "巴拿马", City: "巴拿马城"},
	"SJO": {Code: "SJO", CountryCode: "CR", Country: "哥斯达黎加", City: "圣何塞"},
	"JNB": {Code: "JNB", CountryCode: "ZA", Country: "南非", City: "约翰内斯堡"},
	"CPT": {Code: "CPT", CountryCode: "ZA", Country: "南非", City: "开普敦"},
	"DUR": {Code: "DUR", CountryCode: "ZA", Country: "南非", City: "德班"},
	"CAI": {Code: "CAI", CountryCode: "EG", Country: "埃及", City: "开罗"},
	"NBO": {Code: "NBO", CountryCode: "KE", Country: "肯尼亚", City: "内罗毕"},
	"LOS": {Code: "LOS", CountryCode: "NG", Country: "尼日利亚", City: "拉各斯"},
	"CMN": {Code: "CMN", CountryCode: "MA", Country: "摩洛哥", City: "卡萨布兰卡"},
}

var restrictedGeminiCountries = map[string]bool{
	"HK": true,
	"MO": true,
	"CN": true,
	"RU": true,
	"BY": true,
	"IR": true,
	"KP": true,
	"SY": true,
	"CU": true,
}

var safeGeminiCountries = map[string]bool{
	"DE": true, "US": true, "JP": true, "SG": true, "GB": true, "NL": true,
	"FR": true, "CH": true, "CA": true, "AU": true, "NZ": true, "KR": true,
	"TW": true, "SE": true, "FI": true, "NO": true, "DK": true, "PL": true,
	"IT": true, "ES": true, "AT": true, "BE": true, "IE": true, "CZ": true,
	"PT": true, "LU": true, "HU": true, "RO": true, "BG": true, "GR": true,
	"EE": true, "LV": true, "LT": true, "IS": true, "HR": true, "SK": true,
	"RS": true, "CY": true, "MY": true, "TH": true, "VN": true, "PH": true,
	"ID": true, "IN": true, "LK": true, "NP": true, "BD": true, "PK": true,
	"KH": true, "LA": true, "MN": true, "GU": true, "AE": true, "QA": true,
	"BH": true, "SA": true, "OM": true, "KW": true, "JO": true, "IL": true,
	"TR": true, "BR": true, "AR": true, "CL": true, "CO": true, "PE": true,
	"MX": true, "PA": true, "CR": true, "ZA": true, "EG": true, "KE": true,
	"NG": true, "MA": true,
}

// LookupColo looks up a Cloudflare IATA PoP code (case-insensitive).
func LookupColo(code string) (ColoInfo, bool) {
	key := strings.ToUpper(strings.TrimSpace(code))
	if key == "" {
		return ColoInfo{}, false
	}
	info, ok := coloMap[key]
	return info, ok
}

// FormatLocation formats a ColoInfo into a readable Chinese location label.
func FormatLocation(info ColoInfo) string {
	if info.Country == "" && info.City == "" {
		return ""
	}
	if info.City == "" || info.City == info.Country {
		return info.Country
	}
	if info.Country == "" {
		return info.City
	}
	return info.Country + " · " + info.City
}

// GeminiSafety classifies an ISO 3166-1 alpha-2 country/region code for Gemini availability:
// "restricted", "safe", or "unknown".
func GeminiSafety(countryCode string) string {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if cc == "" {
		return "unknown"
	}
	if restrictedGeminiCountries[cc] {
		return "restricted"
	}
	if safeGeminiCountries[cc] {
		return "safe"
	}
	return "unknown"
}

var alpha3ToAlpha2 = map[string]string{
	// Restricted regions
	"CHN": "CN", "HKG": "HK", "MAC": "MO", "RUS": "RU", "BLR": "BY",
	"IRN": "IR", "PRK": "KP", "SYR": "SY", "CUB": "CU",
	// Common & Asia-Pacific / Europe / Americas
	"DEU": "DE", "USA": "US", "JPN": "JP", "SGP": "SG", "KOR": "KR",
	"TWN": "TW", "GBR": "GB", "NLD": "NL", "FRA": "FR", "CAN": "CA",
	"AUS": "AU", "NZL": "NZ", "CHE": "CH", "SWE": "SE", "FIN": "FI",
	"NOR": "NO", "DNK": "DK", "POL": "PL", "ITA": "IT", "ESP": "ES",
	"AUT": "AT", "BEL": "BE", "IRL": "IE", "CZE": "CZ", "PRT": "PT",
	"LUX": "LU", "HUN": "HU", "ROU": "RO", "BGR": "BG", "GRC": "GR",
	"EST": "EE", "LVA": "LV", "LTU": "LT", "ISL": "IS", "HRV": "HR",
	"SVK": "SK", "SRB": "RS", "CYP": "CY", "MYS": "MY", "THA": "TH",
	"VNM": "VN", "PHL": "PH", "IDN": "ID", "IND": "IN", "LKA": "LK",
	"NPL": "NP", "BGD": "BD", "PAK": "PK", "KHM": "KH", "LAO": "LA",
	"MMR": "MM", "MNG": "MN", "GUM": "GU", "ARE": "AE", "QAT": "QA",
	"BHR": "BH", "SAU": "SA", "OMN": "OM", "KWT": "KW", "JOR": "JO",
	"ISR": "IL", "TUR": "TR", "BRA": "BR", "ARG": "AR", "CHL": "CL",
	"COL": "CO", "PER": "PE", "MEX": "MX", "PAN": "PA", "CRI": "CR",
	"ZAF": "ZA", "EGY": "EG", "KEN": "KE", "NGA": "NG", "MAR": "MA",
}

// Alpha3ToAlpha2 converts an ISO 3166-1 alpha-3 country code (as returned by Gemini SSR)
// into an alpha-2 code, or returns "" if unknown.
func Alpha3ToAlpha2(code string) string {
	key := strings.ToUpper(strings.TrimSpace(code))
	if len(key) == 2 {
		return key
	}
	return alpha3ToAlpha2[key]
}

// IsAsiaPacificCountry reports whether an alpha-2 country code belongs to low-latency Asia-Pacific regions.
func IsAsiaPacificCountry(cc string) bool {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "JP", "KR", "SG", "TW", "HK", "MO":
		return true
	default:
		return false
	}
}
