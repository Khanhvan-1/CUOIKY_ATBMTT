import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Presentation, PresentationFile } from '@oai/artifact-tool';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const build=path.join(root,'tools','.build');
const output=path.join(root,'output','Bao_cao_demo_DT137.pptx');
const skill='C:/Users/NB/.codex/plugins/cache/openai-primary-runtime/presentations/26.1011.11113/skills/presentations';
const runtime='C:/Users/NB/.cache/codex-runtimes/codex-primary-runtime/dependencies';
process.env.RUNTIME_NODE_MODULES=path.join(runtime,'node/node_modules');
await fs.mkdir(build,{recursive:true});
const summaryText=(await fs.readFile(path.join(root,'experiments/final_run/summary.csv'),'utf8')).replace(/^\uFEFF/,'').trim().split(/\r?\n/);
const fields=summaryText.shift().split(',');
const summary=summaryText.map(line=>Object.fromEntries(line.split(',').map((v,i)=>[fields[i],v])));
const main=['CVSS','CVSS_EPSS','CVSS_EPSS_KEV'];
const values=main.map(name=>Number((100*Number(summary.find(r=>r.cohort==='all_candidates'&&r.policy===name&&r.k==='100').recall_mean)).toFixed(2)));
const deck=Presentation.create({slideSize:{width:1280,height:720}});
deck.theme.defaultFont='Arial';

function text(slide,value,x,y,w,h,size=30,bold=false,color='#163349'){
  const shape=slide.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});
  shape.text=value;
  shape.text.style={typeface:'Arial',fontSize:size,bold,color};
  return shape;
}
function slide(title,notes){
  const s=deck.slides.add();s.background.fill='#FFFFFF';
  text(s,title,70,50,1140,100,44,true);
  text(s,String(deck.slides.items.length),1170,664,40,25,16,false,'#607581');
  s.speakerNotes.text=notes;
  return s;
}
let s=slide('Ưu tiên CVE bằng CVSS, EPSS và KEV','Đề tài DT137. Báo cáo bằng PowerPoint rồi chạy thực nghiệm trực tiếp theo docs/DEMO.md.');
text(s,'Đề tài DT137',72,192,1100,54,32,false);
text(s,'Đánh giá hồi cứu trên 68.286 CVE',72,282,1110,88,49,true);
text(s,'Cutoff 17/06/2026\nCửa sổ nhãn kết thúc 24/09/2026',72,421,1100,108,30,false);
text(s,'Kết quả có giới hạn do thiếu CVSS lịch sử tại cutoff.',72,604,1100,40,24,false,'#805329');

s=slide('Bài toán ưu tiên vá lỗ hổng','Nguồn: docs/PROTOCOL.md, config.json. Giới thiệu các tín hiệu sử dụng trong thực nghiệm.');
text(s,'CVSS: mức độ nghiêm trọng của lỗ hổng\nEPSS: xác suất khai thác và thứ hạng percentile\nKEV: lỗ hổng đã được ghi nhận bị khai thác',72,190,1140,210,31);
text(s,'Ngân sách vá có hạn: chọn CVE nào trước?\nĐánh giá bằng CVE được thêm vào KEV về sau.',72,460,1140,130,32,true);

s=slide('Luồng xử lý dữ liệu','Nguồn: src/prepare_data.py, src/run_pipeline.py và experiments/final_run/data_audit.json. Ghép theo CVE ID; chỉ giữ candidate đủ dữ liệu.');
text(s,'1. Xác thực checksum của bốn file nguồn\n2. Đọc NVD, EPSS và KEV; ghép theo CVE ID\n3. Lọc ngày công bố, bản ghi lỗi và thiếu điểm\n4. Xếp hạng theo chính sách, cohort và seed\n5. Xuất metric, top CVE, log và checksum',72,183,1140,340,31);
text(s,'68.286 ứng viên sau xử lý; 24 nhãn future KEV.',72,590,1140,50,29,true);

s=slide('Dữ liệu và câu hỏi nghiên cứu','Nguồn: experiments/final_run/data_audit.json; docs/PROTOCOL.md. NVD feeds https://nvd.nist.gov/vuln/data-feeds ; FIRST https://www.first.org/epss/data ; KEV https://github.com/cisagov/kev-data .');
text(s,'68.286',72,174,400,90,66,true);
text(s,'CVE đủ dữ liệu',72,278,400,50,28);
text(s,'24',550,174,300,90,66,true);
text(s,'future KEV',550,278,330,50,28);
text(s,'Thêm EPSS có giúp tìm future KEV trong top K?\nHistorical KEV ảnh hưởng thế nào tới hàng đợi?\nKết quả có bền vững khi đổi trọng số và cohort?',72,393,1140,190,30);

s=slide('Chính sách và cách đánh giá','Nguồn: config.json; src/core.py. Phép tích CVSS/10 nhân xác suất EPSS là biến thể cấp CVE lấy cảm hứng từ severity × probability. Bài nền https://doi.org/10.1093/cybsec/tyae032 ; không tái lập bản đồ hay metric county.');
text(s,'S = a × CVSS/10 + b × EPSS percentile + c × KEV',72,180,1140,100,34,true);
text(s,'CVSS-only\nCVSS + EPSS: 70:30\nCVSS + EPSS + KEV: 50:30:20',72,308,1100,160,32);
text(s,'K = 10, 25, 50, 100\nRecall@K, nDCG@K và workload đạt 50% recall',72,518,1100,95,28);

s=slide('Recall@100 trên tất cả ứng viên','Nguồn: experiments/final_run/summary.csv, cohort all_candidates, trung bình các seed 42, 123, 2026. Số hit trung bình lần lượt 1,33; 3; 0 trong 24 positive. Không coi ba seed là ba tập dữ liệu độc lập.');
s.charts.add('bar',{position:{left:95,top:175,width:1080,height:375},categories:['CVSS','CVSS + EPSS','CVSS + EPSS + KEV'],series:[{name:'Recall (%)',values,fill:'#28729B'}],hasLegend:false,dataLabels:{showValue:true,position:'outEnd',textStyle:{fontSize:24}},xAxis:{textStyle:{fontSize:21}},yAxis:{textStyle:{fontSize:22},majorGridlines:{style:'solid',fill:'#E3E8EC',width:1}}});
text(s,'Đơn vị: phần trăm. Trung bình ba seed phá hòa.',72,590,1120,42,24,false,'#526773');

s=slide('KEV đã biết và KEV xuất hiện về sau','Nguồn: experiments/final_run/summary.csv và cohort_status.csv. unknown_at_cutoff có 68.032 candidate và 24 positive. 62,5:37,5 giữ tỉ lệ 5:3 khi bỏ KEV. Không khuyến nghị bỏ historical KEV khỏi quy trình vá thực tế.');
text(s,'254 CVE đã có KEV tại cutoff',72,184,1100,70,40,true);
text(s,'Điểm thưởng historical KEV có thể chiếm vị trí đầu\nkhi metric chỉ chấm future KEV.',72,290,1120,125,32);
text(s,'Cohort chưa có KEV giúp kiểm tra riêng câu hỏi dự báo.\nAblation 62,5:37,5 giữ nguyên tỉ lệ CVSS:EPSS.',72,469,1120,130,30);

s=slide('Giới hạn thời gian cần công bố','Nguồn: experiments/final_run/data_audit.json; cohort_status.csv. lastModified là thời điểm sửa toàn bản ghi, không riêng điểm CVSS. Cần snapshot NVD lịch sử hoặc change history để xác nhận điểm tại cutoff.');
text(s,'24 / 24 future KEV',72,182,1140,92,62,true,'#805329');
text(s,'nằm trong nhóm bản ghi NVD cập nhật sau cutoff',72,295,1140,80,30);
text(s,'Lọc toàn bộ nhóm này làm mất hết positive.\nKhông thể đánh giá cohort đó bằng Recall = 0.\nChưa chứng minh đã loại hoàn toàn look-ahead.',72,425,1140,170,30);

s=slide('Độ tin cậy và khả năng tái lập','Nguồn: experiments/final_run/tests.log, legacy_comparison.csv, recall_intervals.csv, paired_tests.csv, run_metadata.json. Kiểm định McNemar theo positive CVE, hiệu chỉnh Holm cả họ; CI Wilson giả định độc lập CVE và có điều kiện trên snapshot.');
text(s,'18 kiểm thử đạt\n12 dòng kết quả cũ được tái tạo trong sai số 1e-12',72,181,1140,145,34,true);
text(s,'Wilson 95% theo từng seed và kiểm định cặp có hiệu chỉnh.\nBa seed chỉ đo độ nhạy phá hòa.\nLưu cấu hình, hash, thời gian và bộ nhớ mỗi run.',72,386,1140,177,29);
text(s,'Khác biệt mô tả chưa tự động chứng minh ưu thế ngoài mẫu.',72,610,1140,40,23,false,'#805329');

s=slide('Đọc kết quả thực nghiệm','Nguồn: docs/PROTOCOL.md; experiments/final_run/summary.csv, workloads.csv.');
text(s,'Recall@K: tìm được bao nhiêu trong 24 future KEV?\nnDCG@K: CVE đúng có được đưa lên đầu không?\nWorkload: cần xét bao nhiêu CVE để đạt 50% recall?',72,190,1140,220,30);
text(s,'summary.csv: so sánh chính sách trên cùng cohort\ntop_rankings.csv: danh sách CVE và điểm ưu tiên\ntests.log: bằng chứng kiểm thử của lần chạy',72,465,1140,165,28);

s=slide('Demo trực tiếp và kết luận','Nguồn: README.md, docs/DEMO.md, experiments/final_run. Chạy python -B -X utf8 src/run_demo.py từ thư mục DT137. Script chạy mới toàn bộ pipeline và truyền chính thư mục mới cho demo.py. Thời gian tham khảo khoảng 73 giây trên máy đã kiểm chứng; kết luận có điều kiện trên snapshot được cung cấp.');
text(s,'python -B -X utf8 src/run_demo.py',72,190,1140,66,32,true);
text(s,'Chạy mới → bảng so sánh → top CVE → nơi lưu kết quả',72,284,1140,66,29);
text(s,'CVSS + EPSS cải thiện một số metric trên cohort chính.\nMục tiêu future KEV cần tách khỏi ưu tiên KEV đã biết.\nBước tiếp theo: CVSS lịch sử và cửa sổ kiểm chứng mới.',72,430,1140,180,29);

for(let i=0;i<deck.slides.items.length;i++){
  const png=await deck.export({slide:deck.slides.items[i],format:'png',scale:1});
  await fs.writeFile(path.join(build,`slide-${i+1}.png`),new Uint8Array(await png.arrayBuffer()));
}
const candidate=path.join(build,'candidate.pptx');
await (await PresentationFile.exportPptx(deck)).save(candidate);
const {finalizePresentation}=await import(pathToFileURL(path.join(skill,'container_tools/artifact_tool_utils.mjs')).href);
const result=await finalizePresentation({workspaceDir:root,candidatePath:candidate,finalPath:output,materializeLiteralChartWorkbooks:true,pythonExecutable:path.join(runtime,'python/python.exe'),integrityValidatorPath:path.join(skill,'container_tools/inspect_presentation_package_integrity.py'),layoutValidatorPath:path.join(skill,'container_tools/inspect_presentation_layout_geometry.py'),layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-bullet-geometry','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:path.join(build,'slides.validation.json')});
console.log(JSON.stringify(result));
