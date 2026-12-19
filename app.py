
import streamlit as st
import subprocess
import hashlib
import shutil
import json
from pathlib import Path
from datetime import datetime, timezone

# ----------------------------------
# MEMSCOPE - VERSION 0.1
# Automated Windows Memory Forensics
# ----------------------------------

st.set_page_config(
    page_title="MEMSCOPE",
    page_icon="🔬",
    layout="wide"
)

# Application heading
st.title("🔬 MEMSCOPE")
st.subheader("Automated Windows Memory Forensic Analysis")

st.write(
    "Version 0.1 | Powered by Volatility 3"
)

st.divider()

# RAM dump selection
st.header("Evidence Input")

ram_path = st.text_input(
    "Enter the complete RAM dump file path",
    placeholder=r"C:\Evidence\memory.raw"
)

# Function to calculate SHA-256
def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for block in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            sha256.update(block)

    return sha256.hexdigest()


# Analysis button
if st.button("Start Analysis", type="primary"):

    if not ram_path.strip():

        st.error("Please enter a RAM dump file path.")

    else:

        evidence = Path(ram_path.strip())

        if not evidence.is_file():

            st.error("RAM dump file not found.")

        else:

            # Locate Volatility executable
            vol_path = shutil.which("vol")

            if not vol_path:

                st.error(
                    "Volatility 3 was not found. "
                    "Check whether it is installed "
                    "in the active virtual environment."
                )

            else:

                st.info("Calculating evidence hash...")

                try:

                    # Calculate evidence hash
                    evidence_hash = calculate_hash(
                        evidence
                    )

                    st.success("SHA-256 calculated.")

                    st.code(evidence_hash)

                    # Create case output directory
                    timestamp = datetime.now(
                        timezone.utc
                    ).strftime("%Y%m%d_%H%M%S")

                    case_dir = (
                        Path("cases") /
                        f"case_{timestamp}"
                    )

                    case_dir.mkdir(
                        parents=True,
                        exist_ok=True
                    )

                    # Volatility command
                    command = [
                        vol_path,
                        "-f",
                        str(evidence),
                        "windows.info"
                    ]

                    st.header("Volatility Execution")

                    st.write("Executing windows.info...")

                    with st.spinner(
                        "Analysing memory image. "
                        "This may take some time."
                    ):

                        result = subprocess.run(
                            command,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=3600
                        )

                    # Combine output
                    output = (
                        result.stdout +
                        "\n" +
                        result.stderr
                    )

                    # Save raw plugin output
                    output_file = (
                        case_dir / "windows_info.txt"
                    )

                    output_file.write_text(
                        output,
                        encoding="utf-8"
                    )

                    # Save case metadata
                    metadata = {
                        "application": "MEMSCOPE",
                        "version": "0.1",
                        "evidence_file": evidence.name,
                        "evidence_path": str(evidence),
                        "sha256": evidence_hash,
                        "plugin": "windows.info",
                        "execution_time_utc":
                            datetime.now(
                                timezone.utc
                            ).isoformat(),
                        "return_code": result.returncode
                    }

                    metadata_file = (
                        case_dir / "metadata.json"
                    )

                    metadata_file.write_text(
                        json.dumps(
                            metadata,
                            indent=4
                        ),
                        encoding="utf-8"
                    )

                    # Display results
                    if result.returncode == 0:

                        st.success(
                            "Windows memory analysis "
                            "completed successfully!"
                        )

                    else:

                        st.warning(
                            "Volatility returned an error. "
                            "Review the output below."
                        )

                    st.header("Analysis Results")

                    st.text_area(
                        "windows.info output",
                        value=output,
                        height=400
                    )

                    st.header("Evidence Information")

                    st.write(
                        "Evidence:",
                        evidence.name
                    )

                    st.write(
                        "SHA-256:",
                        evidence_hash
                    )

                    st.write(
                        "Plugin return code:",
                        result.returncode
                    )

                    st.write(
                        "Results saved in:",
                        str(case_dir)
                    )

                    st.download_button(
                        "Download Analysis Output",
                        data=output,
                        file_name="windows_info.txt",
                        mime="text/plain"
                    )

                except subprocess.TimeoutExpired:

                    st.error(
                        "Analysis timed out. "
                        "Try again with an appropriate "
                        "timeout or investigate the plugin."
                    )

                except Exception as error:

                    st.error(
                        f"An error occurred: {error}"
                    )

st.divider()

st.caption(
    "MEMSCOPE | Windows Memory Forensics | "
    "For authorised forensic examination only"
)
