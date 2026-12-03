console.log("abcdefghhh")

let submitFile = document.getElementById("testSubmit");
submitFile.addEventListener("click", getData());


document.getElementById("fileChangingForm")
	.addEventListener("submit", async (event) => {
	event.preventDefault();
})

let form = document.getElementById("uploadForm");
const status = document.getElementById("uploadStatus");
form.addEventListener("submit", async (event)=>{
	event.preventDefault();

	const formData = new FormData(form);

	status.textContent = "Uploading...";
	try {
		const res = await fetch("/upload", {
			method: "POST",
			body: formData,
		});

		if (!res.ok) {
			status.textContent = "Upload failed: " + await res.text();
			return;
		}
		status.textContent = "Upload complete";
	} catch (err) {
		status.textContent = "Upload failed: " + err;
	}
})


let currentFileID = "-1";
async function getData(){
	let fileID = document.getElementById("fileIDInput").value;
	if(fileID != currentFileID){
		const jsonDataUrl = "../jsonData/" + fileID
		try {
			const response = await fetch(jsonDataUrl);
			if (!response.ok) {
				throw new Error(`Response status: ${response.status}`);
			}

			let elementDiv = document.getElementById("packetElements");
			elementDiv.children = new Array();
			elementDiv.innerHTML = "";
			const result = await response.json();
			console.log(result);
			result.forEach((ele) => {
				console.log(ele);
				let newDiv = document.createElement("div");
				let newA = document.createElement("a");
				newA.innerHTML = JSON.stringify(ele);
				let packID = ele.id;
				newA.href = "packet/" + packID;
				newDiv.appendChild(newA);
				elementDiv.appendChild(newDiv);
			});
			currentFileID = fileID;
		} catch (error) {
			console.error(error.message);
		}

	}
}
